package bitchat

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"slices"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
)

// Privacy mode (rotating peer IDs).
//
// A node in privacy mode never puts its identity on the air:
//
//   - its wire address is HMAC(privacyKey, epoch)[0:8], rotating every
//     PrivacyEpoch, so packets cannot be linked across epochs;
//   - it sends unsigned TypeAnnounceV2 presence (no keys, no nickname) with
//     recognition tags only its contacts can match;
//   - broadcast signatures (which anyone with its public key could link) and
//     signed leaves are disabled, and so are courier envelopes (they carry
//     the sender's keys).
//
// Contacts are peers we have had a session with. When a session is
// established, a privacy-mode node sends the peer a per-contact secret
// (NoiseRecognition); the peer uses it to recognise each new address. Other
// nodes see an anonymous peer they can still open a handshake with, which
// reveals identities only to the two parties (pqXX encrypts static keys).
// Contacts survive restarts via ExportContacts / ImportContacts.

const defaultPrivacyEpoch = 15 * time.Minute

type contact struct {
	id       PeerID
	out      []byte // our secret for making tags this contact recognises
	in       []byte // contact's secret for recognising its tags
	nickname string
	kem, dsa []byte
}

type privacyState struct {
	key   []byte
	epoch uint32
}

func (n *Node) privacyEnabled() bool { return n.privacy != nil }

func (n *Node) epochNow(now time.Time) uint32 {
	return uint32(now.Unix() / int64(n.cfg.PrivacyEpoch/time.Second))
}

func (n *Node) ephemeralAddr(epoch uint32) PeerID {
	m := hmac.New(sha256.New, n.privacy.key)
	m.Write([]byte("bitchat-pq/v1/address"))
	m.Write(binary.BigEndian.AppendUint32(nil, epoch))
	var a PeerID
	copy(a[:], m.Sum(nil))
	return a
}

func (n *Node) initPrivacy() {
	if !n.cfg.Privacy {
		return
	}
	k, _ := hkdf.Key(sha256.New, n.id.Seed(), nil, "bitchat-pq/v1/privacy", 32)
	n.privacy = &privacyState{key: k}
	n.privacy.epoch = n.epochNow(time.Now())
	n.setAddr(n.ephemeralAddr(n.privacy.epoch), PeerID{})
}

// rotateAddress switches to the next epoch's address when due.
func (n *Node) rotateAddress(now time.Time) bool {
	if !n.privacyEnabled() {
		return false
	}
	e := n.epochNow(now)
	n.mu.Lock()
	if e == n.privacy.epoch {
		n.mu.Unlock()
		return false
	}
	n.privacy.epoch = e
	n.mu.Unlock()
	n.setAddr(n.ephemeralAddr(e), n.curAddr())
	n.log.Debug("rotated address", "addr", n.curAddr())
	return true
}

// Address returns the wire address currently in use (equal to ID() unless
// privacy mode is on).
func (n *Node) Address() PeerID { return n.curAddr() }

func (n *Node) contactLocked(id PeerID) *contact {
	c := n.contacts[id]
	if c == nil {
		c = &contact{id: id}
		n.contacts[id] = c
	}
	return c
}

// onSessionLocked records the peer as a contact and, in privacy mode, sends
// it our recognition secret.
func (n *Node) onSessionLocked(id PeerID, sess *noise.Session) []outFrame {
	c := n.contactLocked(id)
	if pub := sess.Remote(); pub != nil {
		c.kem, c.dsa = pub.KEMKey(), pub.SigningKey()
	}
	if p := n.peers[id]; p != nil && p.nickname != "" {
		c.nickname = p.nickname
	}
	if !n.privacyEnabled() {
		return nil
	}
	if c.out == nil {
		c.out = make([]byte, 32)
		rand.Read(c.out)
	}
	payload, err := (&protocol.Recognition{Secret: c.out, Nickname: n.nickname}).Encode()
	if err != nil {
		return nil
	}
	outs, _ := n.encryptedFramesLocked(id, sess, protocol.NoiseRecognition, payload, "")
	return outs
}

func (n *Node) handleRecognition(from PeerID, data []byte) {
	r, err := protocol.DecodeRecognition(data)
	if err != nil {
		return
	}
	n.mu.Lock()
	c := n.contactLocked(from)
	c.in = r.Secret
	if r.Nickname != "" {
		c.nickname = r.Nickname
	}
	var info *PeerInfo
	if p := n.peers[from]; p != nil && r.Nickname != "" && p.nickname != r.Nickname {
		p.nickname = r.Nickname
		pi := n.peerInfoLocked(p)
		info = &pi
	}
	n.mu.Unlock()
	if info != nil {
		n.events.push(PeerUpdated{Peer: *info})
	}
}

// buildAnnounceV2 makes our identity-free presence packet.
func (n *Node) buildAnnounceV2() (*protocol.Packet, error) {
	addr := n.curAddr()
	n.mu.Lock()
	epoch := n.privacy.epoch
	var tags [][8]byte
	for _, c := range n.contacts {
		if c.out != nil {
			tags = append(tags, protocol.RecognitionTag(c.out, epoch, addr))
		}
	}
	a := protocol.AnnounceV2{Epoch: epoch, Capabilities: n.cfg.Capabilities, Tags: protocol.PadTags(tags)}
	for _, id := range n.neighborsLocked() {
		a.Neighbors = append(a.Neighbors, n.addressOfLocked(id))
	}
	n.mu.Unlock()
	payload, err := a.Encode()
	if err != nil {
		return nil, err
	}
	pkt, err := n.newPacket(protocol.TypeAnnounceV2, nil, payload, false)
	if err != nil {
		return nil, err
	}
	// AnnounceV2 has no TTL field, so receivers detect direct neighbours by
	// MaxTTL: always send it with that.
	pkt.TTL = protocol.MaxTTL
	return pkt, nil
}

// handleAnnounceV2 recognises a contact behind a rotating address, or
// records an anonymous peer.
func (n *Node) handleAnnounceV2(pkt *protocol.Packet, ingress linkKey, outerTTL uint8) {
	a, err := protocol.DecodeAnnounceV2(pkt.Payload)
	if err != nil {
		return
	}
	addr := pkt.Sender
	if time.Since(time.UnixMilli(int64(pkt.Timestamp))) > n.cfg.PeerTimeout {
		return
	}

	n.mu.Lock()
	var match *contact
	for _, c := range n.contacts {
		if c.in == nil {
			continue
		}
		if slices.Contains(a.Tags, protocol.RecognitionTag(c.in, a.Epoch, addr)) {
			match = c
			break
		}
	}
	if match == nil {
		// Presence packets are unsigned. One that claims the address of a
		// peer who proved its identity (the ID is the hash of its keys)
		// is a spoof: it must not touch that peer's state or routes.
		if known := n.peers[addr]; known != nil && known.pub != nil {
			n.mu.Unlock()
			n.reject(pkt.Type, addr, "unsigned presence for a known identity")
			return
		}
	}
	key := addr
	if match != nil {
		key = match.id
		n.bindAliasLocked(addr, match.id)
		if anon := n.peers[addr]; anon != nil && anon.pub == nil {
			delete(n.peers, addr) // we now know who this is
		}
	}
	p := n.peers[key]
	if p == nil {
		if len(n.peers) >= maxPeers {
			n.evictPeerLocked()
		}
		p = &peer{id: key}
		n.peers[key] = p
		if match != nil {
			p.nickname = match.nickname
			if pub, err := identity.NewPublicIdentity(match.kem, match.dsa); err == nil {
				p.pub = pub
			}
		} else {
			p.nickname = "anon-" + addr.String()[:6]
			p.anon = true
		}
	}
	if match != nil {
		p.addr = addr
	}
	wasOnline := p.online
	p.online = true
	p.lastSeen = time.Now()
	p.caps = a.Capabilities
	p.neighbors = a.Neighbors
	introduce := false
	if outerTTL == protocol.MaxTTL {
		k := ingress
		p.direct = &k
		if !wasOnline && !n.isHubLinkLocked(ingress) && time.Since(n.lastIntro[ingress]) > introInterval {
			n.lastIntro[ingress] = time.Now()
			introduce = true
		}
	}
	info := n.peerInfoLocked(p)
	n.mu.Unlock()

	if introduce {
		go func() { _ = n.announce(&ingress) }()
	}
	if !wasOnline {
		n.events.push(PeerJoined{Peer: info})
	}
}

type contactExport struct {
	ID       PeerID `json:"id"`
	Out      []byte `json:"out,omitempty"`
	In       []byte `json:"in,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	KEM      []byte `json:"kem,omitempty"`
	DSA      []byte `json:"dsa,omitempty"`
}

// ExportContacts serialises contacts and their recognition secrets
// (secret: store it encrypted) so privacy-mode recognition survives
// restarts.
func (n *Node) ExportContacts() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []contactExport
	for _, c := range n.contacts {
		out = append(out, contactExport{c.id, c.out, c.in, c.nickname, c.kem, c.dsa})
	}
	return json.Marshal(out)
}

// ImportContacts restores contacts saved with ExportContacts.
func (n *Node) ImportContacts(b []byte) error {
	var in []contactExport
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, e := range in {
		n.contacts[e.ID] = &contact{id: e.ID, out: e.Out, in: e.In, nickname: e.Nickname, kem: e.KEM, dsa: e.DSA}
		if p := n.peers[e.ID]; p == nil && len(e.KEM) > 0 {
			if pub, err := identity.NewPublicIdentity(e.KEM, e.DSA); err == nil && pub.PeerID() == e.ID {
				n.peers[e.ID] = &peer{id: e.ID, pub: pub, nickname: e.Nickname}
			}
		}
	}
	return nil
}
