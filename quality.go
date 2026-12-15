package bitchat

import (
	"crypto/rand"
	"time"

	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
)

// How good is the way to a peer?
//
// A ping goes out on every link a neighbour is heard on; the first answer
// gives the response time, and proves that the link works both ways
// (hearing the neighbour on it does not: linksToLocked). Files measure the
// rate as they travel; without one, a few pings with ballast estimate it.

const (
	linkProofAge     = time.Minute      // how long an answered ping counts
	linkProofRefresh = 10 * time.Second // how often a transfer asks again
	pingExpiry       = 30 * time.Second
	rateAge          = 2 * time.Minute // a measured rate is not probed again until then
	ballastPings     = 3
	ballastSize      = protocol.FilePartSize
	maxPings         = 256
)

// LinkQuality is what was measured on the way to a peer.
type LinkQuality struct {
	RTT       time.Duration // until it answers (0: not measured)
	Rate      float64       // bytes per second (0: not measured)
	Transport string        // what carried it, "" if other nodes are in between
	At        time.Time     // of the latest measurement
}

type linkProof struct {
	at  time.Time
	rtt time.Duration
}

type pingSent struct {
	to   PeerID
	link linkKey // zero: routed over others
	at   time.Time
	// last marks the last of some pings with ballast, sent after a plain
	// one that took rtt.
	ballast, last bool
	rtt           time.Duration
}

// provenLink returns the link among ks with the best answered ping.
func (p *peer) provenLink(ks []linkKey, now time.Time) (best linkKey, ok bool) {
	for _, k := range ks {
		if pr, has := p.proven[k]; has && now.Sub(pr.at) < linkProofAge && (!ok || pr.rtt < p.proven[best].rtt) {
			best, ok = k, true
		}
	}
	return best, ok
}

// Quality returns what is known about the way to a peer.
func (n *Node) Quality(id PeerID) (LinkQuality, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.peers[id]
	if p == nil || p.quality.At.IsZero() {
		return LinkQuality{}, false
	}
	return p.quality, true
}

// Probe measures the way to a peer that is online now; the result comes as
// a QualityChanged event. It opens a session if there is none. Call it
// every few seconds at most, while someone is looking.
func (n *Node) Probe(to PeerID) {
	n.mu.Lock()
	p := n.peers[to]
	if n.closed || p == nil || !p.online || p.caps&protocol.CapTransfer == 0 || n.initiateErrLocked(to) != nil {
		n.mu.Unlock()
		return
	}
	var outs []outFrame
	if s := n.sessionLocked(to); s.sess == nil {
		outs = n.ensureSessionLocked(to)
	} else {
		outs = n.pingLinksLocked(p, s.sess, time.Now())
	}
	n.mu.Unlock()
	n.transmit(outs)
}

// pingLinksLocked pings a peer on each link that may reach it.
func (n *Node) pingLinksLocked(p *peer, sess *noise.Session, now time.Time) []outFrame {
	var outs []outFrame
	links := n.linksToLocked(p, nil)
	for _, k := range links {
		outs = append(outs, n.pingLocked(sess, pingSent{to: p.id, link: k, at: now})...)
	}
	if len(links) == 0 {
		outs = n.pingLocked(sess, pingSent{to: p.id, at: now})
	}
	return outs
}

func (n *Node) pingLocked(sess *noise.Session, ps pingSent) []outFrame {
	for k, o := range n.pings {
		if ps.at.Sub(o.at) > pingExpiry {
			delete(n.pings, k)
		}
	}
	if len(n.pings) >= maxPings {
		return nil
	}
	var nonce [protocol.PingNonceSize]byte
	rand.Read(nonce[:])
	size := len(nonce)
	if ps.ballast {
		size = ballastSize
	}
	data := make([]byte, size)
	copy(data, nonce[:])
	wire := n.addressOfLocked(ps.to)
	ts := nowMillis()
	ct, err := sess.Encrypt(associatedData(n.curAddr(), wire, ts), protocol.EncodeNoisePayload(protocol.NoisePing, data))
	if err != nil {
		return nil
	}
	pkt, err := n.newPacketAt(protocol.TypeNoiseEncrypted, &wire, ct, false, ts)
	if err != nil {
		return nil
	}
	n.pings[nonce] = ps
	if ps.link == (linkKey{}) {
		outs, _ := n.directedFramesLocked(pkt, ps.to, nil)
		return outs
	}
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return nil
	}
	outs := make([]outFrame, len(frames))
	for i, f := range frames {
		outs[i] = outFrame{key: ps.link, frame: f}
	}
	return outs
}

func (n *Node) handlePing(from PeerID, data []byte) {
	if len(data) < protocol.PingNonceSize {
		return
	}
	n.mu.Lock()
	var outs []outFrame
	if s := n.sessions[from]; s != nil && s.sess != nil {
		outs, _ = n.encryptedFramesLocked(from, s.sess, protocol.NoisePong, data[:protocol.PingNonceSize], "")
	}
	n.mu.Unlock()
	n.transmit(outs)
}

func (n *Node) handlePong(from PeerID, data []byte) {
	if len(data) != protocol.PingNonceSize {
		return
	}
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	nonce := [protocol.PingNonceSize]byte(data)
	ps, ok := n.pings[nonce]
	p := n.peers[from]
	if !ok || ps.to != from || p == nil {
		return
	}
	delete(n.pings, nonce)
	took := now.Sub(ps.at)
	if ps.ballast {
		if ps.last && len(n.outgoing[from]) == 0 {
			// What the ballast added is its time on the way.
			extra := max(took-ps.rtt, time.Millisecond)
			n.rateLocked(from, float64(ballastPings*ballastSize)/extra.Seconds(), now)
		}
		return
	}
	q := &p.quality
	if ps.link != (linkKey{}) {
		if p.proven == nil {
			p.proven = map[linkKey]linkProof{}
		}
		p.proven[ps.link] = linkProof{at: now, rtt: took}
		if best, ok := n.bestLinkLocked(p, n.linksToLocked(p, nil), now); ok && best != ps.link {
			return // the other way is used
		}
		if name := ps.link.t.Name(); name != q.Transport {
			*q = LinkQuality{Transport: name} // what was measured was another way
		}
	} else if q.Transport != "" {
		*q = LinkQuality{}
	}
	if q.RTT == 0 || took < q.RTT/4 || took > 4*q.RTT {
		q.RTT = took
	} else {
		q.RTT = (q.RTT + took) / 2
	}
	q.At = now
	n.events.push(QualityChanged{PeerID: from, Quality: *q})

	// No rate yet: send some ballast after it.
	if now.Sub(p.rateAt) > rateAge && len(n.outgoing[from]) == 0 {
		if s := n.sessions[from]; s != nil && s.sess != nil {
			p.rateAt = now // whatever comes of it
			var outs []outFrame
			for i := range ballastPings {
				outs = append(outs, n.pingLocked(s.sess, pingSent{
					to: from, link: ps.link, at: now, ballast: true, last: i == ballastPings-1, rtt: took,
				})...)
			}
			go n.transmit(outs)
		}
	}
}

// rateLocked records a measured rate.
func (n *Node) rateLocked(id PeerID, rate float64, now time.Time) {
	p := n.peers[id]
	if p == nil {
		return
	}
	p.rateAt = now
	p.quality.Rate, p.quality.At = rate, now
	if now.Sub(p.rateTold) < 500*time.Millisecond {
		return
	}
	p.rateTold = now
	n.events.push(QualityChanged{PeerID: id, Quality: p.quality})
}
