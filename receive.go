package bitchat

import (
	"encoding/hex"
	mrand "math/rand/v2"
	"time"
	"unicode/utf8"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
)

// introInterval rate-limits announces sent in reply to new neighbours.
const introInterval = 2 * time.Second

// receive processes one frame from a link: decode, deduplicate, handle
// locally, and relay.
func (n *Node) receive(ingress linkKey, frame []byte) {
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	if closed {
		return
	}
	pkt, err := protocol.Decode(frame)
	if err != nil {
		n.reject(0, PeerID{}, "unreadable")
		return
	}
	now := time.Now()
	n.heard(pkt, ingress, now) // copies count: they tell which links reach the sender
	if !n.seen.add(protocol.FrameID(frame), now) {
		if !n.isOwnAddr(pkt.Sender) {
			n.packetActivity(ActivityDuplicate, pkt, pkt.TTL)
		}
		return
	}
	if n.isOwnAddr(pkt.Sender) {
		return // our own packet echoed back
	}
	if n.refused(pkt) {
		return
	}
	if !n.timestampOK(pkt.Timestamp, now) {
		n.reject(pkt.Type, pkt.Sender, "too old, or dated in the future")
		return
	}
	n.packetActivity(ActivityReceived, pkt, pkt.TTL)

	n.handle(pkt, ingress, pkt.TTL, frame)
	n.relay(pkt, frame, ingress)
}

// refused reports whether a packet is, or is a piece of, something public
// that a PrivateOnly node has nothing to do with.
func (n *Node) refused(pkt *protocol.Packet) bool {
	if !n.cfg.PrivateOnly {
		return false
	}
	t := pkt.Type
	if t == protocol.TypeFragment {
		f, err := protocol.DecodeFragment(pkt.Payload)
		if err != nil {
			return true
		}
		t = f.OriginalType
	}
	switch t {
	case protocol.TypeMessage, protocol.TypeFileTransfer, protocol.TypeVoiceFrame,
		protocol.TypeChannelMessage, protocol.TypeChannelFile:
		return true
	}
	return false
}

// timestampOK accepts packets up to MaxClockSkew in the future and up to
// SyncWindow in the past (gossip sync delivers older packets).
func (n *Node) timestampOK(ts uint64, now time.Time) bool {
	if n.cfg.MaxClockSkew < 0 {
		return true
	}
	d := now.Sub(time.UnixMilli(int64(ts)))
	if d < 0 {
		return -d <= n.cfg.MaxClockSkew
	}
	return d <= n.cfg.SyncWindow
}

// relay forwards a frame byte-for-byte with TTL-1 after a random delay
// (TTL unchanged on a transparent node).
func (n *Node) relay(pkt *protocol.Packet, frame []byte, ingress linkKey) {
	if pkt.Type == protocol.TypeRequestSync || pkt.Type == protocol.TypeSyncData || n.isForMe(pkt) {
		return // gossip sync is strictly one hop
	}
	ttl := protocol.FrameTTL(frame)
	var out []byte
	switch {
	case n.cfg.Transparent:
		if ttl == 0 {
			n.packetActivity(ActivityHopLimit, pkt, 0)
			return
		}
		out = frame
	case ttl <= 1:
		n.packetActivity(ActivityHopLimit, pkt, ttl)
		return
	default:
		out = protocol.WithTTL(frame, ttl-1)
	}
	n.mu.Lock()
	var outs []outFrame
	if len(pkt.Route) > 0 && pkt.Recipient != nil {
		for _, k := range n.routedNextHopLocked(pkt, ingress) {
			outs = append(outs, outFrame{key: k, frame: out})
		}
	} else {
		outs = n.routeLocked(out, pkt.Recipient, &ingress)
	}
	n.mu.Unlock()
	if len(outs) == 0 {
		return
	}
	n.packetActivity(ActivityRelayed, pkt, protocol.FrameTTL(out))
	min := 2 * time.Millisecond
	delay := min + mrand.N(n.cfg.RelayJitter)
	time.AfterFunc(delay, func() {
		select {
		case <-n.stop:
		default:
			n.transmit(outs)
		}
	})
}

// handle processes a packet locally. outerTTL is the TTL of the frame as
// it arrived on the link (for reassembled packets, that of the fragment).
func (n *Node) handle(pkt *protocol.Packet, ingress linkKey, outerTTL uint8, frame []byte) {
	if n.park(pkt, ingress, outerTTL, frame) {
		return // signed by a sender whose keys we do not know yet
	}
	switch pkt.Type {
	case protocol.TypeFragment:
		n.handleFragment(pkt, ingress, outerTTL)
	case protocol.TypeAnnounce:
		n.handleAnnounce(pkt, ingress, outerTTL, frame)
	case protocol.TypeMessage:
		if pkt.IsBroadcast() {
			n.handlePublicMessage(pkt, frame)
		}
	case protocol.TypeFileTransfer:
		if pkt.IsBroadcast() {
			n.handlePublicFile(pkt)
		}
	case protocol.TypeLeave:
		n.handleLeave(pkt)
	case protocol.TypeRequestSync:
		n.handleRequestSync(pkt, ingress)
	case protocol.TypeSyncData:
		n.handleSyncData(pkt, ingress)
	case protocol.TypeCourierEnvelope:
		n.handleCourier(pkt, frame)
	case protocol.TypeAnnounceV2:
		n.handleAnnounceV2(pkt, ingress, outerTTL)
	case protocol.TypeVoiceFrame:
		if pkt.IsBroadcast() {
			n.handlePublicVoice(pkt)
		}
	case protocol.TypeChannelMessage:
		if pkt.IsBroadcast() {
			n.handleChannelMessage(pkt, frame)
		}
	case protocol.TypeChannelFile:
		if pkt.IsBroadcast() {
			n.handleChannelFile(pkt, frame)
		}
	case protocol.TypeGroupMessage:
		if pkt.IsBroadcast() {
			n.handleGroupMessage(pkt, frame)
		}
	case protocol.TypeGroupFile:
		if pkt.IsBroadcast() {
			n.handleGroupFile(pkt, frame)
		}
	case protocol.TypeNoiseHandshake:
		if n.sessionTrafficForMe(pkt) {
			n.handleHandshake(pkt)
		}
	case protocol.TypeNoiseEncrypted:
		if n.sessionTrafficForMe(pkt) {
			n.handleEncrypted(pkt)
		}
	}
}

// sessionTrafficForMe reports whether to act on a handshake or encrypted
// packet. A privacy-mode node ignores those addressed to its permanent ID:
// contacts use its rotating address, and any reaction (a reply, a new
// handshake) would come from that address and so reveal which one is ours
// to whoever knows the permanent ID.
func (n *Node) sessionTrafficForMe(pkt *protocol.Packet) bool {
	if !n.isForMe(pkt) {
		return false
	}
	return !(n.privacyStrict() && *pkt.Recipient == n.me)
}

func (n *Node) handleFragment(pkt *protocol.Packet, ingress linkKey, outerTTL uint8) {
	f, err := protocol.DecodeFragment(pkt.Payload)
	if err != nil || f.OriginalType == protocol.TypeFragment {
		return
	}
	// Fragments addressed to someone else are only relayed, except courier
	// envelopes, which couriers reassemble to store.
	if pkt.Recipient != nil && !n.isForMe(pkt) &&
		(n.couriers == nil || f.OriginalType != protocol.TypeCourierEnvelope) {
		return
	}
	frame, done := n.reasm.Add(pkt.Sender, f)
	if !done {
		return
	}
	inner, err := protocol.Decode(frame)
	if err != nil || inner.Sender != pkt.Sender || inner.Type != f.OriginalType {
		n.reject(protocol.TypeFragment, pkt.Sender, "pieces do not fit together")
		return
	}
	if !n.seen.add(protocol.FrameID(frame), time.Now()) {
		return
	}
	// The reassembled frame still has the originator's TTL; give it the
	// hop budget it really has left (the fragments'), which is what gossip
	// sync serves it with. The frame ID does not cover the TTL.
	frame = protocol.WithTTL(frame, outerTTL)
	inner.TTL = outerTTL
	n.handle(inner, ingress, outerTTL, frame)
}

func (n *Node) handleAnnounce(pkt *protocol.Packet, ingress linkKey, outerTTL uint8, frame []byte) {
	a, err := protocol.DecodeAnnouncement(pkt.Payload)
	if err != nil {
		return
	}
	pub, err := identity.NewPublicIdentity(a.KEMKey, a.SigningKey)
	if err != nil || pub.PeerID() != pkt.Sender {
		n.reject(pkt.Type, pkt.Sender, "keys do not match the sender")
		return
	}
	if err := pub.VerifyPacket(pkt); err != nil {
		n.reject(pkt.Type, pkt.Sender, "bad signature")
		return
	}
	n.mu.Lock()
	if n.keyConflictLocked(pkt.Sender, pub) {
		n.mu.Unlock()
		n.reject(pkt.Type, pkt.Sender, "keys changed")
		return
	}
	n.mu.Unlock()
	n.syncs.add(pkt, frame)
	// Announces older than PeerTimeout (e.g. from gossip sync) teach us
	// keys and nicknames but do not mark the peer online.
	fresh := time.Since(time.UnixMilli(int64(pkt.Timestamp))) <= n.cfg.PeerTimeout
	defer n.releaseParked(pkt.Sender)

	n.mu.Lock()
	p := n.peers[pkt.Sender]
	isNew := p == nil
	if isNew {
		if len(n.peers) >= maxPeers {
			n.evictPeerLocked()
		}
		p = &peer{id: pkt.Sender}
		n.peers[pkt.Sender] = p
	}
	wasOnline := p.online
	nickChanged := p.nickname != "" && p.nickname != a.Nickname
	if pkt.Timestamp < p.annTS {
		n.mu.Unlock()
		return // older than an announce we already processed
	}
	p.annTS = pkt.Timestamp
	p.nickname = a.Nickname
	p.pub = pub
	p.anon = false
	delete(n.aliases, pkt.Sender) // a proven identity is never an alias
	p.neighbors = a.Neighbors
	p.caps = a.Capabilities
	p.originTTL = a.OriginTTL()
	if !fresh {
		n.mu.Unlock()
		return
	}
	p.lastSeen = time.Now()
	p.online = true
	introduce := false
	if outerTTL == a.OriginTTL() {
		k := ingress
		p.direct = &k
		p.heardOn(k, time.Now())
		// A newly seen direct neighbour may have joined a shared link
		// after our last announce: answer with ours (rate limited). Not
		// on hub links: every client would answer every newcomer, and the
		// hub's gossip sync already hands newcomers our announce.
		if !wasOnline && !n.isHubLinkLocked(ingress) && time.Since(n.lastIntro[ingress]) > introInterval {
			n.lastIntro[ingress] = time.Now()
			introduce = true
		}
	}
	info := n.peerInfoLocked(p)
	c := n.contacts[pkt.Sender]
	pair := c != nil && c.pairing
	var outs []outFrame
	if !wasOnline {
		outs = n.peerAppearedLocked(p.id)
	}
	n.mu.Unlock()
	n.transmit(outs)

	if pair {
		go func() { _ = n.Connect(pkt.Sender) }() // the inviter is here: finish pairing
	}
	go n.courierFlush(pkt.Sender)
	if introduce {
		go func() {
			if err := n.announce(&ingress); err != nil {
				n.log.Debug("announce failed", "err", err)
			}
		}()
	}

	switch {
	case !wasOnline:
		n.events.push(PeerJoined{Peer: info})
	case nickChanged:
		n.events.push(PeerUpdated{Peer: info})
	}
}

// verifiedSender looks up the sender's identity and checks pkt's signature.
// It returns the nickname and whether the signature verified. ok is false
// if the packet carries a signature that fails verification (forgery).
func (n *Node) verifiedSender(pkt *protocol.Packet) (nick string, verified, ok bool) {
	n.mu.Lock()
	id := n.resolveLocked(pkt.Sender)
	p := n.peers[id]
	var pub *identity.PublicIdentity
	if p != nil {
		nick, pub = p.nickname, p.pub
	}
	n.mu.Unlock()
	if len(pkt.Signature) == 0 || pub == nil {
		return nick, false, true
	}
	if err := pub.VerifyPacket(pkt); err != nil {
		return nick, false, false
	}
	n.touch(id)
	return nick, true, true
}

// acceptUnsigned applies Config.RejectUnsigned to a broadcast whose
// signature did not verify (missing, or the sender's keys are unknown).
func (n *Node) acceptUnsigned(pkt *protocol.Packet, verified bool) bool {
	if verified || !n.cfg.RejectUnsigned {
		return true
	}
	n.reject(pkt.Type, pkt.Sender, "not signed")
	return false
}

// senderID resolves the identity behind a packet's sender address.
func (n *Node) senderID(pkt *protocol.Packet) PeerID {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.resolveLocked(pkt.Sender)
}

func (n *Node) touch(id PeerID) {
	n.mu.Lock()
	if p := n.peers[id]; p != nil {
		p.lastSeen = time.Now()
	}
	n.mu.Unlock()
}

func (n *Node) handlePublicMessage(pkt *protocol.Packet, frame []byte) {
	if len(pkt.Payload) == 0 || len(pkt.Payload) > MaxMessageLen || !utf8.Valid(pkt.Payload) {
		return
	}
	nick, verified, ok := n.verifiedSender(pkt)
	if !ok {
		n.reject(pkt.Type, pkt.Sender, "bad signature")
		return
	}
	if !n.acceptUnsigned(pkt, verified) {
		return
	}
	id, first := n.firstContent(pkt)
	if !first {
		return // the same message in another encoding
	}
	n.syncs.add(pkt, frame)
	n.events.push(PublicMessage{
		ID:        hex.EncodeToString(id[:]),
		From:      n.senderID(pkt),
		Nickname:  nick,
		Text:      string(pkt.Payload),
		Timestamp: time.UnixMilli(int64(pkt.Timestamp)),
		Verified:  verified,
	})
}

func (n *Node) handlePublicFile(pkt *protocol.Packet) {
	f, err := protocol.DecodeFile(pkt.Payload)
	if err != nil {
		return
	}
	nick, verified, ok := n.verifiedSender(pkt)
	if !ok || !n.acceptUnsigned(pkt, verified) {
		return
	}
	if _, first := n.firstContent(pkt); !first {
		return
	}
	n.events.push(FileReceived{From: n.senderID(pkt), Nickname: nick, Verified: verified, File: *f})
}

func (n *Node) handleLeave(pkt *protocol.Packet) {
	if len(pkt.Signature) == 0 {
		return
	}
	n.mu.Lock()
	p := n.peers[n.resolveLocked(pkt.Sender)]
	var pub *identity.PublicIdentity
	var annTS uint64
	if p != nil {
		pub, annTS = p.pub, p.annTS
	}
	n.mu.Unlock()
	if pub == nil || pub.VerifyPacket(pkt) != nil {
		return
	}
	// A leave is only news while it is fresh and newer than the peer's
	// last announce. Otherwise it is an old one being replayed (the
	// signature stays valid forever) to log the peer out and drop its
	// session after it came back.
	if pkt.Timestamp < annTS || time.Since(time.UnixMilli(int64(pkt.Timestamp))) > n.cfg.PeerTimeout {
		n.reject(pkt.Type, pkt.Sender, "stale leave")
		return
	}
	n.mu.Lock()
	was := p.online
	p.online = false
	p.direct, p.heard = nil, nil
	nick := p.nickname
	n.dropSessionLocked(p.id)
	n.mu.Unlock()
	if was {
		n.events.push(PeerLeft{PeerID: p.id, Nickname: nick})
	}
}

// isHubLinkLocked reports whether k is a link to a relay hub.
func (n *Node) isHubLinkLocked(k linkKey) bool {
	l, ok := n.links[k]
	return ok && l.info.Hub
}
