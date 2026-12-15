package bitchat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
)

const (
	maxPendingPerPeer     = 128
	maxHandshakeAttempts  = 3
	handshakeRespInterval = 2 * time.Second
	rehandshakeInterval   = 10 * time.Second
	// restartHandshakeAfter is how old an unanswered handshake must be to
	// be started over when its peer appears.
	restartHandshakeAfter = 2 * time.Second

	// Encrypted packets that arrive while a handshake is running are kept
	// until it finishes (see holdEarlyLocked).
	maxEarlyPerPeer      = 32
	maxEarlyBytesPerPeer = 256 << 10
	maxEarlyBytesTotal   = 4 << 20
)

// session tracks the post-quantum session state with one identity.
type session struct {
	hs       *noise.Handshake
	hsStart  time.Time
	hsAddr   PeerID // wire address the running handshake talks to
	sess     *noise.Session
	pending  []pendingPayload
	attempts int
	lastResp time.Time // last time we answered a message-1 (rate limit)
	lastRehs time.Time // last time we re-initiated because of decrypt failure
	invite   string    // invite the running handshake was admitted with
	// early holds encrypted packets that arrived during the handshake.
	early      []*protocol.Packet
	earlyBytes int
}

type pendingPayload struct {
	t     protocol.NoisePayloadType
	data  []byte
	msgID string
}

// prologue binds the wire addresses of both parties into the handshake
// transcript so a relay cannot splice handshakes between peers.
func prologue(initiator, responder PeerID) []byte {
	p := make([]byte, 0, 13+2*protocol.PeerIDSize)
	p = append(p, "bitchat-pq/v1"...)
	p = append(p, initiator[:]...)
	return append(p, responder[:]...)
}

// associatedData binds the sender and recipient addresses and the packet
// timestamp to every transport message. The packet header itself is not
// encrypted, so without this a relay could redirect a ciphertext or change
// the time the application shows for a message.
func associatedData(from, to PeerID, ts uint64) []byte {
	ad := make([]byte, 0, 2*protocol.PeerIDSize+8)
	ad = append(ad, from[:]...)
	ad = append(ad, to[:]...)
	return binary.BigEndian.AppendUint64(ad, ts)
}

// holdEarlyLocked keeps an encrypted packet that arrived while a handshake
// with its sender is running. The peer that writes the last handshake
// message sends its queued payloads right behind it; on a mesh those small
// packets overtake the large, fragmented handshake message. Without this
// they would be dropped and the messages lost.
//
// Nothing is known about a held packet yet (anyone can write a sender
// address), so the store is small and is emptied when the handshake ends.
func (n *Node) holdEarlyLocked(s *session, pkt *protocol.Packet) {
	size := len(pkt.Payload)
	if len(s.early) >= maxEarlyPerPeer || s.earlyBytes+size > maxEarlyBytesPerPeer ||
		n.earlyBytes+size > maxEarlyBytesTotal {
		return
	}
	s.early = append(s.early, pkt)
	s.earlyBytes += size
	n.earlyBytes += size
}

// takeEarlyLocked empties the store of s and returns what it held.
func (n *Node) takeEarlyLocked(s *session) []*protocol.Packet {
	early := s.early
	n.earlyBytes -= s.earlyBytes
	s.early, s.earlyBytes = nil, 0
	return early
}

// dropSessionLocked forgets the session state kept for id.
func (n *Node) dropSessionLocked(id PeerID) {
	if s := n.sessions[id]; s != nil {
		n.takeEarlyLocked(s)
		delete(n.sessions, id)
	}
}

func (n *Node) sessionLocked(id PeerID) *session {
	s := n.sessions[id]
	if s == nil {
		s = &session{}
		n.sessions[id] = s
	}
	return s
}

// sendEncrypted encrypts and sends a payload to identity to, queueing it
// until a session is established if necessary.
func (n *Node) sendEncrypted(to PeerID, t protocol.NoisePayloadType, data []byte, msgID string) error {
	if to == n.me {
		return errors.New("bitchat: cannot send to self")
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return errors.New("bitchat: node closed")
	}
	if err := n.initiateErrLocked(to); err != nil {
		n.mu.Unlock()
		return err
	}
	if n.shouldUseCourierLocked(to, t) {
		outs, err := n.courierDepositLocked(to, t, data)
		n.mu.Unlock()
		n.transmit(marked(outs, to, msgID))
		return err
	}
	s := n.sessionLocked(to)
	var outs []outFrame
	var err error
	if s.sess != nil {
		outs, err = n.encryptedFramesLocked(to, s.sess, t, data, msgID)
		if time.Since(s.sess.Created()) > n.cfg.SessionMaxAge {
			outs = append(outs, n.ensureHandshakeLocked(to, s)...) // refresh keys, keep old session meanwhile
		}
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

func (n *Node) encryptedFramesLocked(to PeerID, sess *noise.Session, t protocol.NoisePayloadType, data []byte, msgID string) ([]outFrame, error) {
	if msgID != "" && t == protocol.NoisePrivateMessage && n.routes.Mode != RouteKnown {
		return n.deliverLocked(to, sess, data, msgID)
	}
	wire := n.addressOfLocked(to)
	ts := nowMillis()
	ct, err := sess.Encrypt(associatedData(n.curAddr(), wire, ts), protocol.EncodeNoisePayload(t, data))
	if err != nil {
		return nil, err
	}
	pkt, err := n.newPacketAt(protocol.TypeNoiseEncrypted, &wire, ct, false, ts)
	if err != nil {
		return nil, err
	}
	var ack *routedAck
	if msgID != "" && (t == protocol.NoisePrivateMessage || t == protocol.NoisePrivateFile) {
		ack = &routedAck{msgID: msgID, t: t, data: data}
	}
	outs, err := n.directedFramesLocked(pkt, to, ack)
	return marked(outs, to, msgID), err
}

// framesLocked encodes pkt and routes it (flooding, or straight to a
// direct neighbour).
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

func (n *Node) handshakeFramesLocked(to PeerID, wire PeerID, step uint8, msg []byte, firstAttempt bool) []outFrame {
	hm := protocol.HandshakeMessage{Step: step, Data: msg}
	pkt, err := n.newPacket(protocol.TypeNoiseHandshake, &wire, hm.Encode(), false)
	if err != nil {
		return nil
	}
	var outs []outFrame
	if firstAttempt && n.routes.Mode != RouteEverywhere {
		outs, err = n.directedFramesLocked(pkt, to, nil)
	} else {
		// Retries always flood, on every link (with RouteEverywhere, all do):
		// the way to the peer that the first attempt took may be the problem.
		var frames [][]byte
		frames, err = n.encodeOwn(pkt)
		for _, f := range frames {
			outs = append(outs, n.routeLocked(f, nil, nil)...)
		}
	}
	if err != nil {
		n.log.Debug("handshake encode failed", "err", err)
	}
	return outs
}

// ensureSessionLocked starts a handshake with identity to unless a session
// exists or a handshake is already running.
func (n *Node) ensureSessionLocked(to PeerID) []outFrame {
	s := n.sessionLocked(to)
	if s.sess != nil {
		return nil
	}
	return n.ensureHandshakeLocked(to, s)
}

func (n *Node) ensureHandshakeLocked(to PeerID, s *session) []outFrame {
	if s.hs != nil && time.Since(s.hsStart) < n.cfg.HandshakeTimeout {
		return nil
	}
	return n.startHandshakeLocked(to, s)
}

func (n *Node) startHandshakeLocked(to PeerID, s *session) []outFrame {
	if err := n.initiateErrLocked(to); err != nil {
		n.log.Debug("handshake not started", "peer", to, "err", err)
		return nil
	}
	wire := n.addressOfLocked(to)
	self := n.curAddr()
	hs := noise.NewInitiator(n.id, prologue(self, wire))
	ek, err := hs.EphemeralKey()
	if err != nil {
		n.log.Debug("handshake init failed", "err", err)
		return nil
	}
	// If the peer gave us a recognition secret (it runs in privacy mode,
	// or invited us), prove we are its contact: it answers nobody else.
	msg, err := hs.WriteMessage(n.handshakeProofLocked(to, ek, self, wire))
	if err != nil {
		n.log.Debug("handshake init failed", "err", err)
		return nil
	}
	s.hs, s.hsStart, s.hsAddr = hs, time.Now(), wire
	s.attempts++
	n.log.Debug("handshake start", "peer", to, "attempt", s.attempts)
	return n.handshakeFramesLocked(to, wire, 1, msg, s.attempts == 1)
}

// authenticateLocked checks that the identity proven in a handshake may
// speak for wire address from. It returns the identity key the session must
// live under.
//
// A peer ID is the hash of the peer's keys, so an address that is an
// identity can only be answered by that identity. The one exception is a
// rotating privacy-mode address, which is bound to whichever identity
// proves itself there:
//
//   - as responder, an address we know nothing about may be such an
//     address (we may simply not have seen its presence packet yet);
//   - as initiator we chose the address ourselves, so it must be one we saw
//     announced anonymously. Anything else is an identity ID the caller asked
//     for, and a different identity answering it is an impostor who would
//     otherwise receive the messages queued for that peer.
func (n *Node) authenticateLocked(from PeerID, proven PeerID, initiator bool) (PeerID, bool) {
	if from == proven {
		return proven, true
	}
	p := n.peers[from]
	if p != nil && p.pub != nil {
		return from, false // a known identity lives at this address
	}
	if id, ok := n.aliases[from]; ok {
		return id, id == proven
	}
	if initiator && (p == nil || !p.anon || n.privacyStrict()) {
		return from, false
	}
	if p != nil {
		delete(n.peers, from) // anonymous entry: we now know who it is
	}
	n.bindAliasLocked(from, proven)
	return proven, true
}

func (n *Node) handleHandshake(pkt *protocol.Packet) {
	hm, err := protocol.DecodeHandshakeMessage(pkt.Payload)
	if err != nil {
		return
	}
	from := pkt.Sender
	local := *pkt.Recipient // the address the peer used for us
	now := time.Now()

	n.mu.Lock()
	key := n.resolveLocked(from)
	s := n.sessionLocked(key)
	var outs []outFrame
	var established *SessionEstablished
	fail := func(stage string, err error) {
		n.log.Debug("handshake failed", "peer", from, "stage", stage, "err", err)
		s.hs = nil
		n.takeEarlyLocked(s)
	}
	// rebind moves the session to the authenticated identity.
	rebind := func(remote *identity.PublicIdentity, initiator bool) bool {
		proven := remote.PeerID()
		if n.keyConflictLocked(proven, remote) {
			fail("identity", errors.New("handshake identity differs from the keys known for this peer"))
			return false
		}
		id, ok := n.authenticateLocked(from, proven, initiator)
		if !ok {
			fail("identity", errors.New("handshake identity does not match address"))
			return false
		}
		if id != key {
			if old := n.sessions[id]; old != nil {
				n.takeEarlyLocked(old)
				s.pending = append(old.pending, s.pending...)
				if s.sess == nil {
					s.sess = old.sess
				}
			}
			n.sessions[id] = s
			delete(n.sessions, key)
			key = id
		}
		return true
	}

	switch hm.Step {
	case 1:
		if s.hs != nil && s.hs.Initiator() && s.hs.NextStep() == 2 && now.Sub(s.hsStart) < n.cfg.HandshakeTimeout {
			// Simultaneous open: the lower address stays initiator.
			if bytes.Compare(local[:], from[:]) < 0 {
				break
			}
		}
		if now.Sub(s.lastResp) < handshakeRespInterval {
			break
		}
		hs := noise.NewResponder(n.id, prologue(from, local))
		payload, err := hs.ReadMessage(hm.Data)
		if err != nil {
			// Not fail(): junk must not cancel a handshake in progress.
			n.log.Debug("handshake failed", "peer", from, "stage", "read1", "err", err)
			break
		}
		invite := ""
		if n.privacyStrict() {
			// Our reply names us. Give it only to someone who proves to be
			// a contact, bound to this handshake's ephemeral key.
			var ok bool
			if invite, ok = n.checkProofLocked(payload, hm.Data[:noise.EphemeralKeySize], from, local); !ok {
				n.log.Debug("handshake from a non-contact ignored", "peer", from)
				break
			}
		}
		s.lastResp = now
		out, err := hs.WriteMessage(nil)
		if err != nil {
			fail("write2", err)
			break
		}
		s.hs, s.hsStart, s.hsAddr, s.invite = hs, now, from, invite
		outs = n.handshakeFramesLocked(key, from, 2, out, true)

	case 2:
		hs := s.hs
		if hs == nil || !hs.Initiator() || hs.NextStep() != 2 {
			break
		}
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read2", err)
			break
		}
		if !rebind(hs.RemoteIdentity(), true) {
			break
		}
		out, err := hs.WriteMessage(nil)
		if err != nil {
			fail("write3", err)
			break
		}
		outs = n.handshakeFramesLocked(key, from, 3, out, true)

	case 3:
		hs := s.hs
		if hs == nil || hs.Initiator() || hs.NextStep() != 3 {
			break
		}
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read3", err)
			break
		}
		if !rebind(hs.RemoteIdentity(), false) {
			break
		}
		out, err := hs.WriteMessage(nil)
		if err != nil {
			fail("write4", err)
			break
		}
		outs = n.handshakeFramesLocked(key, from, 4, out, true)
		established, outs = n.establishLocked(key, s, outs)

	case 4:
		hs := s.hs
		if hs == nil || !hs.Initiator() || hs.NextStep() != 4 {
			break
		}
		if _, err := hs.ReadMessage(hm.Data); err != nil {
			fail("read4", err)
			break
		}
		established, outs = n.establishLocked(key, s, nil)
	}
	var early []*protocol.Packet
	if s.hs == nil {
		early = n.takeEarlyLocked(s) // the handshake finished, one way or the other
	}
	n.mu.Unlock()

	n.transmit(outs)
	if established != nil {
		n.events.push(*established)
		n.releaseParked(established.PeerID)
		for _, pkt := range early {
			n.openEncrypted(pkt, true)
		}
	}
}

// establishLocked installs the completed session and flushes the queue.
func (n *Node) establishLocked(id PeerID, s *session, outs []outFrame) (*SessionEstablished, []outFrame) {
	initiator := s.hs.Initiator()
	sess, err := s.hs.Session()
	if err != nil {
		s.hs = nil
		n.takeEarlyLocked(s)
		return nil, outs
	}
	sess.SetRekeyPolicy(n.cfg.RekeyInterval, n.cfg.RekeyMessages)
	s.sess, s.hs, s.attempts = sess, nil, 0
	if s.invite != "" {
		delete(n.invites, s.invite) // invites are single use
		s.invite = ""
	}

	p := n.peers[id]
	if p == nil {
		if len(n.peers) >= maxPeers {
			n.evictPeerLocked()
		}
		p = &peer{id: id}
		n.peers[id] = p
	}
	if p.pub == nil {
		p.pub = sess.Remote()
	}
	p.anon = false
	delete(n.aliases, id) // id is a proven identity: it can never be someone's alias
	p.lastSeen = time.Now()
	if !s.hsAddr.IsZero() && s.hsAddr != id {
		p.addr = s.hsAddr // privacy-mode peer: keep talking to its address
	}
	outs = append(outs, n.onSessionLocked(id, sess, initiator)...)

	for _, q := range s.pending {
		more, err := n.encryptedFramesLocked(id, sess, q.t, q.data, q.msgID)
		if err != nil {
			continue
		}
		outs = append(outs, more...)
	}
	s.pending = nil
	outs = append(outs, n.resumeTransfersLocked(id, time.Now())...)
	n.log.Debug("session established", "peer", id)
	return &SessionEstablished{
		PeerID:        id,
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
		n.takeEarlyLocked(s)
		if s.sess != nil || len(s.pending) == 0 {
			continue
		}
		if s.attempts < maxHandshakeAttempts {
			outs = append(outs, n.startHandshakeLocked(id, s)...)
			continue
		}
		// The peer is unreachable now: hand what can travel sealed to
		// couriers, which deliver it when the peer comes back.
		for _, q := range s.pending {
			if n.canCourierLocked(id, q.t) {
				more, err := n.courierDepositLocked(id, q.t, q.data)
				if err == nil {
					outs = append(outs, marked(more, id, q.msgID)...)
					continue
				}
			}
			if q.msgID != "" {
				n.events.push(SendFailed{PeerID: id, MessageID: q.msgID, Reason: "no session could be established"})
			}
		}
		s.pending, s.attempts = nil, 0
	}
	return outs
}

// peerAppearedLocked starts over a handshake that was sent while the peer
// was not there to hear it, so that what waits for it goes out now and not
// when that handshake times out.
func (n *Node) peerAppearedLocked(id PeerID) []outFrame {
	resume := n.resumeTransfersLocked(id, time.Now())
	s := n.sessions[id]
	if s == nil || s.sess != nil || len(s.pending) == 0 {
		return resume
	}
	if s.hs != nil {
		if !s.hs.Initiator() || s.hs.NextStep() != 2 || time.Since(s.hsStart) < restartHandshakeAfter {
			return resume
		}
		s.hs = nil
		n.takeEarlyLocked(s)
	}
	s.attempts = 0
	return append(resume, n.startHandshakeLocked(id, s)...)
}

// rehandshakeLocked re-initiates a session when the peer sends traffic we
// cannot decrypt (e.g. we restarted and lost the session). Rate limited.
func (n *Node) rehandshakeLocked(id PeerID, s *session) []outFrame {
	if time.Since(s.lastRehs) < rehandshakeInterval {
		return nil
	}
	if s.hs != nil && time.Since(s.hsStart) < n.cfg.HandshakeTimeout {
		return nil
	}
	s.lastRehs = time.Now()
	return n.startHandshakeLocked(id, s)
}

func (n *Node) handleEncrypted(pkt *protocol.Packet) { n.openEncrypted(pkt, false) }

// openEncrypted handles a session packet. held marks one that waited for
// its handshake to finish: it gets one try and no reaction if that fails.
func (n *Node) openEncrypted(pkt *protocol.Packet, held bool) {
	n.mu.Lock()
	from := n.resolveLocked(pkt.Sender)
	s := n.sessionLocked(from)
	sess := s.sess
	if sess == nil {
		var outs []outFrame
		switch {
		case held:
		case s.hs != nil:
			n.holdEarlyLocked(s, pkt) // probably the first traffic of the session being set up
		default:
			outs = n.rehandshakeLocked(from, s)
		}
		n.mu.Unlock()
		n.transmit(outs)
		return
	}
	n.mu.Unlock()

	pt, err := sess.Decrypt(associatedData(pkt.Sender, *pkt.Recipient, pkt.Timestamp), pkt.Payload)
	if err != nil {
		if held {
			return
		}
		n.mu.Lock()
		var outs []outFrame
		switch {
		case s.sess != sess: // replaced meanwhile
		case s.hs != nil:
			// A new session is being set up next to the old one (the peer
			// restarted): this may already belong to the new one.
			n.holdEarlyLocked(s, pkt)
		case !errors.Is(err, noise.ErrReplay):
			outs = n.rehandshakeLocked(from, s)
		}
		n.mu.Unlock()
		n.transmit(outs)
		return
	}
	t, data, err := protocol.DecodeNoisePayload(pt)
	if err != nil {
		return
	}
	n.mu.Lock()
	if p := n.peers[from]; p != nil {
		p.lastSeen = time.Now()
	}
	var outs []outFrame
	if s.sess == sess {
		outs = n.sessionKeyUpkeepLocked(from, sess) // the peer holds this session
	}
	n.mu.Unlock()
	n.transmit(outs)
	n.handleNoisePayload(from, t, data, time.UnixMilli(int64(pkt.Timestamp)), false)
}

// handleNoisePayload dispatches a decrypted payload (from a session or a
// courier envelope).
func (n *Node) handleNoisePayload(from PeerID, t protocol.NoisePayloadType, data []byte, ts time.Time, viaCourier bool) {
	if viaCourier && !courierPayload(t) {
		// Anything else may only come from a live session. In particular
		// payloads that install keys (offline keys, recognition secrets): an
		// old envelope replayed later would roll those keys back.
		return
	}
	n.mu.Lock()
	nick := ""
	if p := n.peers[from]; p != nil {
		nick = p.nickname
	}
	n.mu.Unlock()

	switch t {
	case protocol.NoisePrivateMessage:
		m, err := protocol.DecodePrivateMessage(data)
		if err != nil {
			return
		}
		n.ackDelivered(from, m.ID, viaCourier)
		if !n.firstDelivery(from, m.ID) {
			return
		}
		n.events.push(PrivateMessage{ID: m.ID, From: from, Nickname: nick, Text: m.Content, Timestamp: ts, ViaCourier: viaCourier})
	case protocol.NoiseDelivered:
		n.events.push(Delivered{PeerID: from, MessageID: string(data)})
		n.confirmDelivery(string(data))
	case protocol.NoiseReadReceipt:
		n.events.push(ReadReceipt{PeerID: from, MessageID: string(data)})
	case protocol.NoisePrivateFile:
		f, err := protocol.DecodeFile(data)
		if err != nil {
			return
		}
		n.ackDelivered(from, f.ID, viaCourier)
		if !n.firstDelivery(from, f.ID) {
			return
		}
		n.events.push(FileReceived{From: from, Nickname: nick, Private: true, Verified: true, File: *f, ViaCourier: viaCourier})
	case protocol.NoiseAppData:
		n.events.push(DataReceived{From: from, Data: data})
	default:
		n.handleExtendedPayload(from, t, data, ts)
	}
}

// ackDelivered sends a delivery receipt: over the session when the sender
// is reachable, otherwise sealed to couriers if we know its keys.
func (n *Node) ackDelivered(to PeerID, id string, viaCourier bool) {
	if viaCourier && n.privacyStrict() {
		// Envelopes reach us by our permanent ID. Answering one from the
		// rotating address would tell its sender (anyone who has our public
		// keys can send one) where we are.
		return
	}
	n.mu.Lock()
	p := n.peers[to]
	online := p != nil && p.online
	s := n.sessions[to]
	hasSession := s != nil && s.sess != nil
	courier := n.canCourierLocked(to, protocol.NoiseDelivered)
	n.mu.Unlock()
	if online || hasSession || courier {
		_ = n.sendEncrypted(to, protocol.NoiseDelivered, []byte(id), "")
	}
}
