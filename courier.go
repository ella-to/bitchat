package bitchat

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
)

// Store-and-forward couriers.
//
// When a private payload is addressed to a peer we know (we have its
// ML-KEM key from an earlier announce) but that is not online, the sender
// seals it to the recipient's static ML-KEM-768 key, signs the envelope
// with ML-DSA-65 and floods it towards the recipient. Nodes running with
// Config.Courier (typically always-on relays) store such envelopes and
// deliver them when the recipient announces itself again. Recipients
// deduplicate by envelope ID, so a live copy and a courier copy are fine.

const (
	maxCourierTTL           = 24 * time.Hour
	courierMaxPerRecipient  = 32
	courierMaxPerSender     = 64
	courierMaxTotal         = 2048
	courierMaxBytes         = 32 << 20
	courierMaxDeliveries    = 3
	courierRedeliverBackoff = 30 * time.Second
)

var errNoCourierKey = errors.New("bitchat: recipient key unknown")

// courierPayload reports whether a session payload type may travel in an
// envelope.
func courierPayload(t protocol.NoisePayloadType) bool {
	switch t {
	case protocol.NoisePrivateMessage, protocol.NoisePrivateFile, protocol.NoiseAppData,
		protocol.NoiseGroupInvite, protocol.NoiseGroupUpdate,
		protocol.NoiseDelivered, protocol.NoiseReadReceipt:
		return true
	}
	return false
}

func (n *Node) shouldUseCourierLocked(to PeerID, t protocol.NoisePayloadType) bool {
	p := n.peers[to]
	return n.canCourierLocked(to, t) && !p.online
}

// canCourierLocked reports whether a payload for to may travel in a
// courier envelope: under the forward-secret offline key to gave us, or
// (unless RequireOfflineForwardSecrecy) sealed to to's long-term key.
func (n *Node) canCourierLocked(to PeerID, t protocol.NoisePayloadType) bool {
	if n.cfg.DisableCourier || !courierPayload(t) {
		return false
	}
	p := n.peers[to]
	if p == nil {
		return false
	}
	if n.hasOfflineKeyLocked(to) {
		return true
	}
	return p.pub != nil && !n.cfg.RequireOfflineForwardSecrecy
}

func courierKey(ss []byte, env *protocol.CourierEnvelope, from, to PeerID) []byte {
	info := make([]byte, 0, 64)
	info = append(info, "bitchat-pq/v1/courier"...)
	info = append(info, env.ID[:]...)
	info = append(info, from[:]...)
	info = append(info, to[:]...)
	info = binary.BigEndian.AppendUint64(info, env.Expiry)
	k, err := hkdf.Key(sha256.New, ss, nil, string(info), chacha20poly1305.KeySize)
	if err != nil {
		panic(err)
	}
	return k
}

func courierAD(env *protocol.CourierEnvelope) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), env.ID[:]...), env.Expiry)
}

// courierDepositLocked seals a payload for an offline recipient.
func (n *Node) courierDepositLocked(to PeerID, t protocol.NoisePayloadType, data []byte) ([]outFrame, error) {
	if c := n.contacts[to]; c != nil && c.offSend != nil {
		return n.sealedDepositLocked(to, c, t, data) // forward secret
	}
	if n.cfg.RequireOfflineForwardSecrecy {
		return nil, errNoOfflineKey
	}
	// No offline key yet (we never had a session with to): fall back to
	// its long-term key. Readable later by whoever steals that key.
	p := n.peers[to]
	if p == nil || p.pub == nil {
		return nil, errNoCourierKey
	}
	env := &protocol.CourierEnvelope{
		Expiry:    uint64(time.Now().Add(n.cfg.CourierTTL).UnixMilli()),
		SenderKEM: n.id.Public().KEMKey(),
		SenderDSA: n.id.Public().SigningKey(),
	}
	rand.Read(env.ID[:])
	ss, ct := p.pub.Encapsulate()
	env.KEMCiphertext = ct
	aead, _ := chacha20poly1305.New(courierKey(ss, env, n.me, to))
	env.Ciphertext = aead.Seal(nil, make([]byte, chacha20poly1305.NonceSize), protocol.EncodeNoisePayload(t, data), courierAD(env))
	payload, err := env.Encode()
	if err != nil {
		return nil, err
	}
	// Envelopes are addressed by stable identity: the recipient must be
	// able to verify the sender without knowing any ephemeral address.
	pkt := &protocol.Packet{
		Type: protocol.TypeCourierEnvelope, TTL: n.TTL(), Timestamp: nowMillis(),
		Sender: n.me, Recipient: &to, Payload: payload,
	}
	if err := n.id.SignPacket(pkt); err != nil {
		return nil, err
	}
	if n.couriers != nil {
		if frame, err := pkt.Marshal(); err == nil {
			n.couriers.add(to, n.me, env.ID, frame, time.UnixMilli(int64(env.Expiry)), false)
		}
	}
	n.log.Debug("courier deposit", "to", to, "bytes", len(payload))
	return n.depositFramesLocked(pkt)
}

func (n *Node) handleCourier(pkt *protocol.Packet, frame []byte) {
	if len(pkt.Payload) == 0 || pkt.Recipient == nil {
		return
	}
	switch pkt.Payload[0] {
	case protocol.CourierDeposit:
		n.handleDeposit(pkt, frame, false)
	case protocol.CourierSealed:
		n.handleSealed(pkt, frame, false)
	case protocol.CourierDelivery:
		if !n.isForMe(pkt) {
			return
		}
		inner, err := protocol.Decode(pkt.Payload[1:])
		if err != nil || inner.Type != protocol.TypeCourierEnvelope || inner.Recipient == nil || len(inner.Payload) == 0 {
			return
		}
		switch inner.Payload[0] {
		case protocol.CourierDeposit:
			n.handleDeposit(inner, pkt.Payload[1:], true)
		case protocol.CourierSealed:
			n.handleSealed(inner, pkt.Payload[1:], true)
		}
	}
}

// carryFor stores an envelope addressed to someone else, if we are a
// courier and it did not come to us as a delivery.
func (n *Node) carryFor(pkt *protocol.Packet, sender, recipient PeerID, id [16]byte, frame []byte, expiry time.Time, delivered bool) {
	if delivered || n.couriers == nil {
		return
	}
	n.mu.Lock()
	p := n.peers[recipient]
	online := p != nil && p.online
	n.mu.Unlock()
	// A recipient that looks online probably gets the flooded envelope
	// directly, but "online" lags behind someone walking away (and
	// senders fall back to couriers exactly when a peer stopped
	// answering): keep it for a single safety redelivery.
	n.couriers.add(recipient, sender, id, frame, expiry, online)
	n.activity(Activity{Kind: ActivityCarried, Type: pkt.Type, From: sender})
}

// handleDeposit verifies a deposit; it opens it if it is for us, and stores
// it if we are a courier and the recipient is away.
func (n *Node) handleDeposit(pkt *protocol.Packet, frame []byte, delivered bool) {
	env, err := protocol.DecodeCourierEnvelope(pkt.Payload)
	if err != nil {
		return
	}
	now := time.Now()
	expiry := time.UnixMilli(int64(env.Expiry))
	if !expiry.After(now) || expiry.After(now.Add(maxCourierTTL+time.Hour)) {
		return
	}
	senderPub, err := identity.NewPublicIdentity(env.SenderKEM, env.SenderDSA)
	if err != nil || senderPub.PeerID() != pkt.Sender || senderPub.VerifyPacket(pkt) != nil {
		n.reject(pkt.Type, pkt.Sender, "bad signature")
		return
	}
	sender, recipient := pkt.Sender, *pkt.Recipient

	if recipient != n.me {
		n.carryFor(pkt, sender, recipient, env.ID, frame, expiry, delivered)
		return
	}

	if !n.firstDelivery(sender, "env:"+hex.EncodeToString(env.ID[:])) {
		return
	}
	ss, err := n.id.Decapsulate(env.KEMCiphertext)
	if err != nil {
		return
	}
	aead, _ := chacha20poly1305.New(courierKey(ss, env, sender, recipient))
	pt, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), env.Ciphertext, courierAD(env))
	if err != nil {
		return
	}
	t, data, err := protocol.DecodeNoisePayload(pt)
	if err != nil {
		return
	}
	n.mu.Lock()
	if n.keyConflictLocked(sender, senderPub) {
		n.mu.Unlock()
		n.reject(pkt.Type, sender, "keys changed")
		return
	}
	p := n.peers[sender]
	if p == nil {
		if len(n.peers) >= maxPeers {
			n.evictPeerLocked()
		}
		p = &peer{id: sender}
		n.peers[sender] = p
	}
	if p.pub == nil {
		p.pub = senderPub
	}
	n.mu.Unlock()
	n.releaseParked(sender)
	n.handleNoisePayload(sender, t, data, time.UnixMilli(int64(pkt.Timestamp)), true)
}

// courierFlush delivers stored envelopes to a peer that just announced.
func (n *Node) courierFlush(id PeerID) {
	if n.couriers == nil {
		return
	}
	frames := n.couriers.due(id)
	if len(frames) == 0 {
		return
	}
	n.mu.Lock()
	var outs []outFrame
	wire := n.addressOfLocked(id)
	for _, f := range frames {
		pkt, err := n.newPacket(protocol.TypeCourierEnvelope, &wire, protocol.EncodeCourierDelivery(f), false)
		if err != nil {
			continue
		}
		more, err := n.directedFramesLocked(pkt, id, nil)
		if err == nil {
			outs = append(outs, more...)
		}
	}
	n.mu.Unlock()
	n.log.Debug("courier delivering", "to", id, "envelopes", len(frames))
	n.activity(Activity{Kind: ActivityHandedOver, Type: protocol.TypeCourierEnvelope, From: id, Count: len(frames)})
	n.transmit(outs)
}

// courierStore holds envelopes for offline recipients.
type courierStore struct {
	mu       sync.Mutex
	byRcpt   map[PeerID][]*courierItem
	bySender map[PeerID]int
	ids      map[[16]byte]bool
	total    int
	bytes    int
}

type courierItem struct {
	id         [16]byte
	sender     PeerID
	frame      []byte
	expiry     time.Time
	deliveries int
	lastTry    time.Time
}

func newCourierStore() *courierStore {
	return &courierStore{byRcpt: map[PeerID][]*courierItem{}, bySender: map[PeerID]int{}, ids: map[[16]byte]bool{}}
}

// add stores an envelope. lastChance keeps it for one delivery attempt
// only, at the recipient's next announce.
func (s *courierStore) add(rcpt, sender PeerID, id [16]byte, frame []byte, expiry time.Time, lastChance bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(time.Now())
	if s.ids[id] || len(s.byRcpt[rcpt]) >= courierMaxPerRecipient || s.bySender[sender] >= courierMaxPerSender ||
		s.total >= courierMaxTotal || s.bytes+len(frame) > courierMaxBytes {
		return
	}
	it := &courierItem{id: id, sender: sender, frame: append([]byte(nil), frame...), expiry: expiry}
	if lastChance {
		it.deliveries = courierMaxDeliveries - 1
	}
	s.byRcpt[rcpt] = append(s.byRcpt[rcpt], it)
	s.ids[id] = true
	s.bySender[sender]++
	s.total++
	s.bytes += len(frame)
}

// due returns envelopes to (re)deliver to rcpt now.
func (s *courierStore) due(rcpt PeerID) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.expireLocked(now)
	var out [][]byte
	for _, it := range s.byRcpt[rcpt] {
		if now.Sub(it.lastTry) < courierRedeliverBackoff {
			continue
		}
		it.lastTry = now
		it.deliveries++
		out = append(out, it.frame)
	}
	// Drop envelopes that reached the delivery limit.
	kept := s.byRcpt[rcpt][:0]
	for _, it := range s.byRcpt[rcpt] {
		if it.deliveries >= courierMaxDeliveries {
			s.dropLocked(it)
			continue
		}
		kept = append(kept, it)
	}
	if len(kept) == 0 {
		delete(s.byRcpt, rcpt)
	} else {
		s.byRcpt[rcpt] = kept
	}
	return out
}

func (s *courierStore) expireLocked(now time.Time) {
	for r, items := range s.byRcpt {
		kept := items[:0]
		for _, it := range items {
			if now.After(it.expiry) {
				s.dropLocked(it)
				continue
			}
			kept = append(kept, it)
		}
		if len(kept) == 0 {
			delete(s.byRcpt, r)
		} else {
			s.byRcpt[r] = kept
		}
	}
}

func (s *courierStore) dropLocked(it *courierItem) {
	delete(s.ids, it.id)
	s.total--
	s.bytes -= len(it.frame)
	if s.bySender[it.sender]--; s.bySender[it.sender] <= 0 {
		delete(s.bySender, it.sender)
	}
}

// Stats returns the number of stored envelopes and their total size.
func (s *courierStore) stats() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total, s.bytes
}
