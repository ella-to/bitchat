package bitchat

import (
	"bytes"
	"errors"
	"time"

	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
)

const (
	maxPendingPerPeer     = 128
	maxHandshakeAttempts  = 3
	handshakeRespInterval = 2 * time.Second
	rehandshakeInterval   = 10 * time.Second
)

// session tracks the post-quantum session state with one peer.
type session struct {
	hs       *noise.Handshake
	hsStart  time.Time
	sess     *noise.Session
	pending  []pendingPayload
	attempts int
	lastResp time.Time // last time we answered a message-1 (rate limit)
	lastRehs time.Time // last time we re-initiated because of decrypt failure
}

type pendingPayload struct {
	t     protocol.NoisePayloadType
	data  []byte
	msgID string
}

// prologue binds the routing identities of both parties into the
// handshake transcript so a relay cannot splice handshakes between peers.
func prologue(initiator, responder PeerID) []byte {
	p := make([]byte, 0, 13+2*protocol.PeerIDSize)
	p = append(p, "bitchat-pq/v1"...)
	p = append(p, initiator[:]...)
	return append(p, responder[:]...)
}

// associatedData binds sender and recipient IDs to every transport message.
func associatedData(from, to PeerID) []byte {
	ad := make([]byte, 0, 2*protocol.PeerIDSize)
	ad = append(ad, from[:]...)
	return append(ad, to[:]...)
}

func (n *Node) sessionLocked(id PeerID) *session {
	s := n.sessions[id]
	if s == nil {
		s = &session{}
		n.sessions[id] = s
	}
	return s
}

// sendEncrypted encrypts and sends a payload, queueing it until a session
// is established if necessary.
func (n *Node) sendEncrypted(to PeerID, t protocol.NoisePayloadType, data []byte, msgID string) error {
	if to == n.me {
		return errors.New("bitchat: cannot send to self")
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return errors.New("bitchat: node closed")
	}
	s := n.sessionLocked(to)
	var outs []outFrame
	var err error
	if s.sess != nil {
		outs, err = n.encryptedFramesLocked(to, s.sess, t, data)
	} else {
		if len(s.pending) >= maxPendingPerPeer {
			n.mu.Unlock()
			return errors.New("bitchat: too many messages queued for peer")
		}
		s.pending = append(s.pending, pendingPayload{t, data, msgID})
		outs = n.ensureSessionLocked(to)
	}
	n.mu.Unlock()
	n.transmit(outs)
	return err
}

func (n *Node) encryptedFramesLocked(to PeerID, sess *noise.Session, t protocol.NoisePayloadType, data []byte) ([]outFrame, error) {
	ct, err := sess.Encrypt(associatedData(n.me, to), protocol.EncodeNoisePayload(t, data))
	if err != nil {
		return nil, err
	}
	pkt, err := n.newPacket(protocol.TypeNoiseEncrypted, &to, ct, false)
	if err != nil {
		return nil, err
	}
	return n.framesLocked(pkt)
}

func (n *Node) framesLocked(pkt *protocol.Packet) ([]outFrame, error) {
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return nil, err
	}
	var outs []outFrame
	for _, f := range frames {
		outs = append(outs, n.routeLocked(f, pkt.Recipient, nil)...)
	}
	return outs, nil
}

func (n *Node) handshakeFramesLocked(to PeerID, step uint8, msg []byte) []outFrame {
	hm := protocol.HandshakeMessage{Step: step, Data: msg}
	pkt, err := n.newPacket(protocol.TypeNoiseHandshake, &to, hm.Encode(), false)
	if err != nil {
		return nil
	}
	outs, err := n.framesLocked(pkt)
	if err != nil {
		n.log.Debug("handshake encode failed", "err", err)
	}
	return outs
}

// ensureSessionLocked starts a handshake with to unless a session exists
// or a handshake is already running.
func (n *Node) ensureSessionLocked(to PeerID) []outFrame {
	s := n.sessionLocked(to)
	if s.sess != nil {
		return nil
	}
	if s.hs != nil && time.Since(s.hsStart) < n.cfg.HandshakeTimeout {
		return nil
	}
	return n.startHandshakeLocked(to, s)
}

func (n *Node) startHandshakeLocked(to PeerID, s *session) []outFrame {
	hs := noise.NewInitiator(n.id, prologue(n.me, to))
	msg, err := hs.WriteMessage(nil)
	if err != nil {
		n.log.Debug("handshake init failed", "err", err)
		return nil
	}
	s.hs, s.hsStart = hs, time.Now()
	s.attempts++
	n.log.Debug("handshake start", "peer", to, "attempt", s.attempts)
	return n.handshakeFramesLocked(to, 1, msg)
}

func (n *Node) handleHandshake(pkt *protocol.Packet) {
	hm, err := protocol.DecodeHandshakeMessage(pkt.Payload)
	if err != nil {
		return
	}
	from := pkt.Sender
	now := time.Now()

	n.mu.Lock()
	s := n.sessionLocked(from)
	var outs []outFrame
	var established *SessionEstablished
	fail := func(stage string, err error) {
		n.log.Debug("handshake failed", "peer", from, "stage", stage, "err", err)
		s.hs = nil
	}

	switch hm.Step {
	case 1:
		if s.hs != nil && s.hs.Initiator() && s.hs.NextStep() == 2 && now.Sub(s.hsStart) < n.cfg.HandshakeTimeout {
			// Simultaneous open: the lower peer ID stays initiator.
			if bytes.Compare(n.me[:], from[:]) < 0 {
				break
			}
		}
		if now.Sub(s.lastResp) < handshakeRespInterval {
			break
		}
		s.lastResp = now
		hs := noise.NewResponder(n.id, prologue(from, n.me))
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read1", err)
			break
		}
		out, err := hs.WriteMessage(nil)
		if err != nil {
			fail("write2", err)
			break
		}
		s.hs, s.hsStart = hs, now
		outs = n.handshakeFramesLocked(from, 2, out)

	case 2:
		hs := s.hs
		if hs == nil || !hs.Initiator() || hs.NextStep() != 2 {
			break
		}
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read2", err)
			break
		}
		if hs.RemoteIdentity().PeerID() != from {
			fail("identity", errors.New("responder identity does not match peer id"))
			break
		}
		out, err := hs.WriteMessage(nil)
		if err != nil {
			fail("write3", err)
			break
		}
		outs = n.handshakeFramesLocked(from, 3, out)

	case 3:
		hs := s.hs
		if hs == nil || hs.Initiator() || hs.NextStep() != 3 {
			break
		}
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read3", err)
			break
		}
		if hs.RemoteIdentity().PeerID() != from {
			fail("identity", errors.New("initiator identity does not match peer id"))
			break
		}
		out, err := hs.WriteMessage(nil)
		if err != nil {
			fail("write4", err)
			break
		}
		outs = n.handshakeFramesLocked(from, 4, out)
		established, outs = n.establishLocked(from, s, outs)

	case 4:
		hs := s.hs
		if hs == nil || !hs.Initiator() || hs.NextStep() != 4 {
			break
		}
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read4", err)
			break
		}
		established, outs = n.establishLocked(from, s, nil)
	}
	n.mu.Unlock()

	n.transmit(outs)
	if established != nil {
		n.events.push(*established)
	}
}

// establishLocked installs the completed session and flushes the queue.
func (n *Node) establishLocked(from PeerID, s *session, outs []outFrame) (*SessionEstablished, []outFrame) {
	sess, err := s.hs.Session()
	if err != nil {
		s.hs = nil
		return nil, outs
	}
	s.sess, s.hs, s.attempts = sess, nil, 0

	p := n.peers[from]
	if p == nil {
		if len(n.peers) >= maxPeers {
			n.evictPeerLocked()
		}
		p = &peer{id: from}
		n.peers[from] = p
	}
	if p.pub == nil {
		p.pub = sess.Remote()
	}
	p.lastSeen = time.Now()

	for _, q := range s.pending {
		more, err := n.encryptedFramesLocked(from, sess, q.t, q.data)
		if err != nil {
			continue
		}
		outs = append(outs, more...)
	}
	s.pending = nil
	n.log.Debug("session established", "peer", from)
	return &SessionEstablished{
		PeerID:        from,
		Fingerprint:   sess.Remote().FingerprintHex(),
		HandshakeHash: sess.HandshakeHash(),
	}, outs
}

// expireHandshakesLocked times out stalled handshakes, retrying while
// payloads are queued.
func (n *Node) expireHandshakesLocked(now time.Time) []outFrame {
	var outs []outFrame
	for id, s := range n.sessions {
		if s.hs == nil && s.sess == nil && len(s.pending) == 0 &&
			now.Sub(s.lastResp) > handshakeRespInterval && now.Sub(s.lastRehs) > rehandshakeInterval {
			delete(n.sessions, id) // idle placeholder (e.g. created by a bogus message 1)
			continue
		}
		if s.hs == nil || now.Sub(s.hsStart) < n.cfg.HandshakeTimeout {
			continue
		}
		s.hs = nil
		if s.sess != nil || len(s.pending) == 0 {
			continue
		}
		if s.attempts < maxHandshakeAttempts {
			outs = append(outs, n.startHandshakeLocked(id, s)...)
			continue
		}
		for _, q := range s.pending {
			if q.msgID != "" {
				n.events.push(SendFailed{PeerID: id, MessageID: q.msgID, Reason: "no session could be established"})
			}
		}
		s.pending, s.attempts = nil, 0
	}
	return outs
}

// rehandshakeLocked re-initiates a session when the peer sends traffic we
// cannot decrypt (e.g. we restarted and lost the session). Rate limited.
func (n *Node) rehandshakeLocked(from PeerID, s *session) []outFrame {
	if time.Since(s.lastRehs) < rehandshakeInterval {
		return nil
	}
	if s.hs != nil && time.Since(s.hsStart) < n.cfg.HandshakeTimeout {
		return nil
	}
	s.lastRehs = time.Now()
	return n.startHandshakeLocked(from, s)
}

func (n *Node) handleEncrypted(pkt *protocol.Packet) {
	from := pkt.Sender
	n.mu.Lock()
	s := n.sessionLocked(from)
	sess := s.sess
	if sess == nil {
		outs := n.rehandshakeLocked(from, s)
		n.mu.Unlock()
		n.transmit(outs)
		return
	}
	n.mu.Unlock()

	pt, err := sess.Decrypt(associatedData(from, n.me), pkt.Payload)
	if err != nil {
		if !errors.Is(err, noise.ErrReplay) {
			n.mu.Lock()
			var outs []outFrame
			if s.sess == sess { // still the same session
				outs = n.rehandshakeLocked(from, s)
			}
			n.mu.Unlock()
			n.transmit(outs)
		}
		return
	}
	t, data, err := protocol.DecodeNoisePayload(pt)
	if err != nil {
		return
	}

	n.mu.Lock()
	nick := ""
	if p := n.peers[from]; p != nil {
		nick = p.nickname
		p.lastSeen = time.Now()
	}
	n.mu.Unlock()

	switch t {
	case protocol.NoisePrivateMessage:
		m, err := protocol.DecodePrivateMessage(data)
		if err != nil {
			return
		}
		n.events.push(PrivateMessage{
			ID:        m.ID,
			From:      from,
			Nickname:  nick,
			Text:      m.Content,
			Timestamp: time.UnixMilli(int64(pkt.Timestamp)),
		})
		_ = n.sendEncrypted(from, protocol.NoiseDelivered, []byte(m.ID), "")
	case protocol.NoiseDelivered:
		n.events.push(Delivered{PeerID: from, MessageID: string(data)})
	case protocol.NoiseReadReceipt:
		n.events.push(ReadReceipt{PeerID: from, MessageID: string(data)})
	case protocol.NoisePrivateFile:
		f, err := protocol.DecodeFile(data)
		if err != nil {
			return
		}
		n.events.push(FileReceived{From: from, Nickname: nick, Private: true, Verified: true, File: *f})
		_ = n.sendEncrypted(from, protocol.NoiseDelivered, []byte(f.ID), "")
	case protocol.NoiseAppData:
		n.events.push(DataReceived{From: from, Data: data})
	}
}
