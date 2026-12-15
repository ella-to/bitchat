package bitchat

import (
	"bytes"
	"encoding/hex"
	"errors"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
)

// Known peers and held-back packets.
//
// An application that verified a contact out of band (a QR code, a saved
// address book) pins the contact's public identity with AddPeer. Pinned
// peers are never forgotten or evicted, couriers can seal envelopes to them
// before their first announce, and their signatures verify immediately.
// Anything claiming the ID of a peer whose keys are known (pinned or learned
// from an announce, a handshake or a courier envelope) with different keys
// is rejected.
//
// Signed broadcasts from a sender whose keys this node does not know yet
// cannot be verified. Instead of surfacing them unverified, the node holds
// them back (bounded) and replays them once the sender's keys arrive (an
// announce, AddPeer, a handshake or a courier envelope).

const (
	maxParkedTotal     = 512
	maxParkedPerSender = 64
	parkedLifetime     = 10 * time.Minute
)

type parkedPacket struct {
	pkt     *protocol.Packet
	frame   []byte
	ingress linkKey
	ttl     uint8
	at      time.Time
}

// AddPeer pins a peer's public identity learned out of band. nickname is
// used until the peer announces its own. It returns the peer's ID.
func (n *Node) AddPeer(pub *identity.PublicIdentity, nickname string) (PeerID, error) {
	if pub == nil {
		return PeerID{}, errors.New("bitchat: nil identity")
	}
	id := pub.PeerID()
	if id == n.me {
		return id, errors.New("bitchat: cannot add self")
	}
	n.mu.Lock()
	p := n.peers[id]
	if p != nil && p.pub != nil && !p.pub.Equal(pub) {
		n.mu.Unlock()
		return id, errors.New("bitchat: a different identity already uses this peer ID")
	}
	if p == nil {
		if len(n.peers) >= maxPeers {
			n.evictPeerLocked()
		}
		p = &peer{id: id}
		n.peers[id] = p
	}
	p.pub, p.pinned, p.anon = pub, true, false
	delete(n.aliases, id)
	if p.nickname == "" {
		p.nickname = nickname
	}
	n.mu.Unlock()
	n.releaseParked(id)
	return id, nil
}

// PinFingerprint records the full identity fingerprint (64 hex characters,
// as returned by Fingerprint) of a contact learned out of band, before its
// keys are known, and returns its peer ID.
//
// A peer ID is only the first 8 bytes of the fingerprint: enough to route
// packets, not enough to identify someone (64 bits can be matched by brute
// force with enough computing power). Exchange and pin full fingerprints for
// contacts that matter. From then on any keys presented for that ID, in an
// announce, a handshake or an envelope, must hash to exactly this
// fingerprint.
func (n *Node) PinFingerprint(fingerprint string) (PeerID, error) {
	fp, err := hex.DecodeString(fingerprint)
	if err != nil || len(fp) != identity.FingerprintSize {
		return PeerID{}, errors.New("bitchat: a fingerprint is 64 hex characters")
	}
	var id PeerID
	copy(id[:], fp)
	if id == n.me {
		return id, errors.New("bitchat: this is your own fingerprint")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if p := n.peers[id]; p != nil && p.pub != nil {
		if known := p.pub.Fingerprint(); !bytes.Equal(known[:], fp) {
			return id, errors.New("bitchat: the keys known for this peer ID have a different fingerprint")
		}
	}
	n.contactLocked(id).fp = fp
	n.events.push(ContactsChanged{})
	return id, nil
}

// RemovePeer unpins a peer added with AddPeer; it is then forgotten like
// any other peer once it goes away.
func (n *Node) RemovePeer(id PeerID) {
	n.mu.Lock()
	if p := n.peers[id]; p != nil {
		p.pinned = false
	}
	n.mu.Unlock()
}

// PeerIdentity returns a known peer's public identity, e.g. to persist it
// and pin it with AddPeer after a restart.
func (n *Node) PeerIdentity(id PeerID) (*identity.PublicIdentity, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p := n.peers[id]
	if p == nil || p.pub == nil {
		return nil, false
	}
	return p.pub, true
}

// keyConflictLocked reports whether pub claims the ID of a peer whose keys
// we already know and they differ. A peer ID is the first 8 bytes of the
// hash of the peer's keys, so the keys behind an ID never legitimately
// change; a mismatch means someone found (or is trying to find) another
// key pair with the same short ID.
func (n *Node) keyConflictLocked(id PeerID, pub *identity.PublicIdentity) bool {
	if p := n.peers[id]; p != nil && p.pub != nil && !p.pub.Equal(pub) {
		return true
	}
	// An accepted invite promised a full fingerprint for this ID.
	if c := n.contacts[id]; c != nil && len(c.fp) == identity.FingerprintSize {
		fp := pub.Fingerprint()
		return !bytes.Equal(c.fp, fp[:])
	}
	return false
}

// heldBackTypes are the signed broadcasts that wait for the sender's keys.
func heldBackType(t protocol.MessageType) bool {
	switch t {
	case protocol.TypeMessage, protocol.TypeFileTransfer, protocol.TypeGroupMessage,
		protocol.TypeChannelMessage, protocol.TypeGroupFile, protocol.TypeChannelFile:
		return true
	}
	return false
}

// park holds back a signed broadcast whose sender's keys are unknown. It
// reports whether the packet was held.
func (n *Node) park(pkt *protocol.Packet, ingress linkKey, ttl uint8, frame []byte) bool {
	if !heldBackType(pkt.Type) || !pkt.IsBroadcast() || len(pkt.Signature) == 0 {
		return false
	}
	now := time.Now()
	n.mu.Lock()
	id := n.resolveLocked(pkt.Sender)
	if p := n.peers[id]; p != nil && p.pub != nil {
		n.mu.Unlock()
		return false
	}
	n.expireParkedLocked(now)
	if n.parkedCount >= maxParkedTotal || len(n.parked[id]) >= maxParkedPerSender {
		n.mu.Unlock()
		n.reject(pkt.Type, pkt.Sender, "too many messages from an unknown sender")
		return true
	}
	n.parked[id] = append(n.parked[id], parkedPacket{pkt: pkt, frame: frame, ingress: ingress, ttl: ttl, at: now})
	n.parkedCount++
	n.mu.Unlock()
	n.activity(Activity{Kind: ActivityHeld, Type: pkt.Type, From: pkt.Sender})
	return true
}

func (n *Node) expireParkedLocked(now time.Time) {
	for id, ps := range n.parked {
		kept := ps[:0]
		for _, p := range ps {
			if now.Sub(p.at) < parkedLifetime {
				kept = append(kept, p)
			}
		}
		n.parkedCount -= len(ps) - len(kept)
		if len(kept) == 0 {
			delete(n.parked, id)
		} else {
			n.parked[id] = kept
		}
	}
}

// releaseParked replays packets held back for a sender whose keys just
// became known.
func (n *Node) releaseParked(id PeerID) {
	n.mu.Lock()
	ps := n.parked[id]
	delete(n.parked, id)
	n.parkedCount -= len(ps)
	n.mu.Unlock()
	for _, p := range ps {
		n.handle(p.pkt, p.ingress, p.ttl, p.frame)
	}
}
