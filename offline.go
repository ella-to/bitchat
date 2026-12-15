package bitchat

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
)

// Forward-secret offline messages.
//
// A plain courier envelope is sealed to the recipient's long-term ML-KEM
// key: whoever records it and later steals that key can read it, however
// old it is. To bound that, peers that have a live session each hand the
// other a random *offline key* inside the session (NoiseOfflineKey). An
// offline message is then encrypted under a key derived from it:
//
//	chain_0     = HKDF(seed, "bitchat-pq/v1/offline-chain")   at the hour the key was issued
//	chain_{h+1} = HKDF(chain_h, "bitchat-pq/v1/offline-step") one step per hour
//	message key = HKDF(chain_h, "bitchat-pq/v1/offline-msg" || envelope id)
//
// Both sides step the chain forward with the clock and erase what they
// stepped past. The sender keeps only the current hour. The recipient keeps
// offlineRetain hours (an envelope lives at most 24 hours), so a message
// older than that cannot be decrypted by anyone, even with every key on the
// device. The ratchet depends only on the key and the time, not on message
// counts, so restoring an older backup of the state loses nothing.
//
// The recipient creates the key and remembers it before sending it, so the
// sender can only ever use a key the recipient holds. A new key is issued
// with every session (healing after a compromise); the recipient keeps older
// ones until it sees the sender use a newer one.
//
// The state lives in the contact and is saved by ExportContacts. A
// recipient that loses it cannot read offline messages sent under the lost
// keys; the next live session issues fresh ones.

const (
	offlineEpoch   = time.Hour
	offlineRetain  = 26 // hours of chain the recipient keeps (24 h envelope life + skew)
	maxOfflineRecv = 4  // offline keys kept per contact for receiving
	maxOfflineSkip = 72 // never step further ahead than this for one message
)

var errNoOfflineKey = errors.New("bitchat: no forward-secret offline key for this peer yet (it is issued during a live session)")

// offChain is one direction of an offline key at some hour.
type offChain struct {
	gen     [8]byte
	epoch   uint32 // hour the stored key belongs to
	key     []byte
	eraseAt time.Time // zero: keep; otherwise drop after this (superseded)
}

func offlineEpochOf(t time.Time) uint32 { return uint32(t.Unix() / int64(offlineEpoch/time.Second)) }

func offKDF(key []byte, info string) []byte {
	out, err := hkdf.Key(sha256.New, key, nil, info, 32)
	if err != nil {
		panic(err)
	}
	return out
}

func newOffChain(seed []byte, epoch uint32) *offChain {
	c := &offChain{epoch: epoch, key: offKDF(seed, "bitchat-pq/v1/offline-chain")}
	copy(c.gen[:], offKDF(seed, "bitchat-pq/v1/offline-id"))
	return c
}

// advance steps the chain forward to hour `to`, erasing earlier keys.
func (c *offChain) advance(to uint32) {
	for c.epoch < to {
		next := offKDF(c.key, "bitchat-pq/v1/offline-step")
		clear(c.key)
		c.key = next
		c.epoch++
	}
}

// keyAt returns the chain key for hour e without changing the chain. It
// fails for hours the chain has stepped past (erased) or absurdly far ahead.
func (c *offChain) keyAt(e uint32) ([]byte, bool) {
	if e < c.epoch || e-c.epoch > maxOfflineSkip {
		return nil, false
	}
	k := append([]byte(nil), c.key...)
	for i := c.epoch; i < e; i++ {
		next := offKDF(k, "bitchat-pq/v1/offline-step")
		clear(k)
		k = next
	}
	return k, true
}

func offMessageKey(chainKey []byte, id [16]byte) []byte {
	return offKDF(chainKey, "bitchat-pq/v1/offline-msg"+string(id[:]))
}

// sealedAD binds the whole envelope header, both identities and the packet
// timestamp to the ciphertext.
func sealedAD(env *protocol.SealedEnvelope, from, to PeerID, ts uint64) []byte {
	ad := append([]byte("bitchat-pq/v1/offline"), env.Header()...)
	ad = append(ad, from[:]...)
	ad = append(ad, to[:]...)
	return binary.BigEndian.AppendUint64(ad, ts)
}

// offlineKeyResend is how long we wait for an acknowledgement before
// sending our offline key again.
const offlineKeyResend = 10 * time.Second

// issueOfflineKeyLocked creates a fresh offline key for contact id to
// reach us with, remembers it, and returns the frames that hand it over
// inside the session.
func (n *Node) issueOfflineKeyLocked(id PeerID, c *contact, sess *noise.Session) []outFrame {
	if n.privacyEnabled() {
		return nil // envelopes are addressed by permanent ID; privacy mode avoids them
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil
	}
	c.offRecv = append([]*offChain{newOffChain(seed, offlineEpochOf(time.Now()))}, c.offRecv...)
	clear(seed)
	if len(c.offRecv) > maxOfflineRecv {
		for _, old := range c.offRecv[maxOfflineRecv:] {
			clear(old.key)
		}
		c.offRecv = c.offRecv[:maxOfflineRecv]
	}
	c.offAcked = false
	n.events.push(ContactsChanged{})
	return n.offlineKeyFramesLocked(id, c, sess)
}

// offlineKeyFramesLocked sends our newest offline key in its current state.
func (n *Node) offlineKeyFramesLocked(id PeerID, c *contact, sess *noise.Session) []outFrame {
	if len(c.offRecv) == 0 {
		return nil
	}
	ch := c.offRecv[0]
	payload, err := (&protocol.OfflineKey{Generation: ch.gen, Epoch: ch.epoch, Key: ch.key}).Encode()
	if err != nil {
		return nil
	}
	c.offSentAt = time.Now()
	outs, _ := n.encryptedFramesLocked(id, sess, protocol.NoiseOfflineKey, payload, "")
	return outs
}

// sessionKeysLocked hands the peer what it needs from us after a session
// was established: an offline key, and in privacy mode the recognition
// secret.
func (n *Node) sessionKeysLocked(id PeerID, c *contact, sess *noise.Session) []outFrame {
	c.keysPending = false
	outs := n.issueOfflineKeyLocked(id, c, sess)
	if !n.privacyEnabled() {
		return outs
	}
	if c.out == nil {
		c.out = make([]byte, 32)
		rand.Read(c.out)
	}
	payload, err := (&protocol.Recognition{Secret: c.out, Nickname: n.nickname}).Encode()
	if err != nil {
		return outs
	}
	more, _ := n.encryptedFramesLocked(id, sess, protocol.NoiseRecognition, payload, "")
	return append(outs, more...)
}

// sessionKeyUpkeepLocked runs whenever a message from id was decrypted in
// sess, which proves id holds the session. A responder waits for that
// before sending its keys: it finishes the handshake first, and what it
// sends right behind the last handshake message can overtake it on the way
// and be undecryptable on arrival. It also re-sends an offline key that was
// not acknowledged.
func (n *Node) sessionKeyUpkeepLocked(id PeerID, sess *noise.Session) []outFrame {
	c := n.contacts[id]
	if c == nil {
		return nil
	}
	if c.keysPending {
		return n.sessionKeysLocked(id, c, sess)
	}
	if !c.offAcked && len(c.offRecv) > 0 && !n.privacyEnabled() && time.Since(c.offSentAt) > offlineKeyResend {
		return n.offlineKeyFramesLocked(id, c, sess)
	}
	return nil
}

// handleOfflineKey installs the key a peer wants to be reached with and
// acknowledges it.
func (n *Node) handleOfflineKey(from PeerID, data []byte) {
	k, err := protocol.DecodeOfflineKey(data)
	if err != nil {
		return
	}
	now := offlineEpochOf(time.Now())
	if k.Epoch > now+2 || now-min(now, k.Epoch) > offlineRetain+2 {
		return // clocks too far apart for an hourly ratchet
	}
	n.mu.Lock()
	c := n.contactLocked(from)
	if c.offSend == nil || c.offSend.gen != k.Generation {
		if c.offSend != nil {
			clear(c.offSend.key)
		}
		c.offSend = &offChain{gen: k.Generation, epoch: k.Epoch, key: k.Key}
		c.offSend.advance(now) // we only ever keep the current hour
		n.events.push(ContactsChanged{})
	}
	n.mu.Unlock()
	_ = n.sendEncrypted(from, protocol.NoiseOfflineKeyAck, k.Generation[:], "")
}

// handleOfflineKeyAck stops re-sending an offline key the peer has.
func (n *Node) handleOfflineKeyAck(from PeerID, data []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c := n.contacts[from]; c != nil && len(c.offRecv) > 0 && len(data) == 8 && string(c.offRecv[0].gen[:]) == string(data) {
		c.offAcked = true
	}
}

// hasOfflineKeyLocked reports whether we can send to forward-secretly
// while it is offline.
func (n *Node) hasOfflineKeyLocked(to PeerID) bool {
	c := n.contacts[to]
	return c != nil && c.offSend != nil
}

// sealedDepositLocked encrypts a payload for an offline recipient under
// the offline key it gave us.
func (n *Node) sealedDepositLocked(to PeerID, c *contact, t protocol.NoisePayloadType, data []byte) ([]outFrame, error) {
	now := time.Now()
	c.offSend.advance(offlineEpochOf(now))
	env := &protocol.SealedEnvelope{
		Expiry:     uint64(now.Add(n.cfg.CourierTTL).UnixMilli()),
		Generation: c.offSend.gen,
		Epoch:      c.offSend.epoch,
	}
	rand.Read(env.ID[:])
	rand.Read(env.Nonce[:])
	ts := uint64(now.UnixMilli())
	mk := offMessageKey(c.offSend.key, env.ID)
	aead, _ := chacha20poly1305.NewX(mk)
	env.Ciphertext = aead.Seal(nil, env.Nonce[:], protocol.EncodeNoisePayload(t, data), sealedAD(env, n.me, to, ts))
	clear(mk)

	pkt := &protocol.Packet{
		Type: protocol.TypeCourierEnvelope, TTL: n.TTL(), Timestamp: ts,
		Sender: n.me, Recipient: &to, Payload: env.Encode(),
	}
	if n.couriers != nil {
		if frame, err := pkt.Marshal(); err == nil {
			n.couriers.add(to, n.me, env.ID, frame, time.UnixMilli(int64(env.Expiry)), false)
		}
	}
	n.log.Debug("courier deposit (forward secret)", "to", to, "bytes", len(pkt.Payload))
	return n.depositFramesLocked(pkt)
}

// handleSealed stores a sealed envelope for someone else (couriers) or
// opens one addressed to us.
func (n *Node) handleSealed(pkt *protocol.Packet, frame []byte, delivered bool) {
	env, err := protocol.DecodeSealedEnvelope(pkt.Payload)
	if err != nil {
		return
	}
	now := time.Now()
	expiry := time.UnixMilli(int64(env.Expiry))
	if !expiry.After(now) || expiry.After(now.Add(maxCourierTTL+time.Hour)) {
		return
	}
	sender, recipient := pkt.Sender, *pkt.Recipient
	if recipient != n.me {
		// Couriers cannot check these (only the two ends hold the key);
		// the store's per-recipient, per-sender and total limits bound abuse.
		n.carryFor(pkt, sender, recipient, env.ID, frame, expiry, delivered)
		return
	}

	n.mu.Lock()
	var chain *offChain
	var idx int
	if c := n.contacts[sender]; c != nil {
		for i, ch := range c.offRecv {
			if ch.gen == env.Generation {
				chain, idx = ch, i
				break
			}
		}
	}
	var ck []byte
	ok := false
	if chain != nil && env.Epoch <= offlineEpochOf(now)+1 {
		ck, ok = chain.keyAt(env.Epoch)
	}
	n.mu.Unlock()
	if !ok {
		n.reject(pkt.Type, sender, "offline message under a key we no longer have (or never issued)")
		return
	}
	mk := offMessageKey(ck, env.ID)
	clear(ck)
	aead, _ := chacha20poly1305.NewX(mk)
	pt, err := aead.Open(nil, env.Nonce[:], env.Ciphertext, sealedAD(env, sender, recipient, pkt.Timestamp))
	clear(mk)
	if err != nil {
		n.reject(pkt.Type, sender, "offline message does not decrypt")
		return
	}
	// Only now is the envelope known to be genuine: remember its ID (a
	// forged copy must not be able to block the real one).
	if !n.firstDelivery(sender, "env:"+hex.EncodeToString(env.ID[:])) {
		return
	}
	t, data, err := protocol.DecodeNoisePayload(pt)
	if err != nil {
		return
	}
	// The sender uses this key, so it has stopped using older ones: they
	// only need to outlive envelopes already on their way.
	n.mu.Lock()
	if c := n.contacts[sender]; c != nil {
		for _, old := range c.offRecv[min(idx+1, len(c.offRecv)):] {
			if old.eraseAt.IsZero() {
				old.eraseAt = now.Add(offlineRetain * offlineEpoch)
			}
		}
	}
	n.mu.Unlock()
	n.handleNoisePayload(sender, t, data, time.UnixMilli(int64(pkt.Timestamp)), true)
}

// advanceOfflineLocked steps every offline key forward with the clock and
// drops superseded ones. Erasing the old steps is what makes old messages
// unreadable.
func (n *Node) advanceOfflineLocked(now time.Time) {
	e := offlineEpochOf(now)
	for _, c := range n.contacts {
		if c.offSend != nil {
			c.offSend.advance(e)
		}
		kept := c.offRecv[:0]
		for _, ch := range c.offRecv {
			if !ch.eraseAt.IsZero() && now.After(ch.eraseAt) {
				clear(ch.key)
				continue
			}
			if e > offlineRetain {
				ch.advance(e - offlineRetain)
			}
			kept = append(kept, ch)
		}
		c.offRecv = kept
	}
}
