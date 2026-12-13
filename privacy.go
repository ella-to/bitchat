package bitchat

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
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
// (NoiseRecognition); the peer uses it to recognise each new address and to
// prove itself when it starts a handshake. Contacts survive restarts via
// ExportContacts / ImportContacts.
//
// Everyone else sees an anonymous peer, and cannot make it say who it is:
//
//   - a handshake is answered only if its first message proves the sender
//     is a contact (protocol.HandshakeProof). Answering anyone would hand our
//     identity to whoever asks, since the responder identifies itself first;
//   - we never start a handshake with an address we cannot recognise, which
//     would send our identity to whoever answers there;
//   - session traffic addressed to our permanent ID is ignored: reacting to
//     it from the rotating address would tell the sender where we are.
//
// Two people who are not contacts yet pair with an invite (CreateInvite /
// AcceptInvite), or the privacy-mode node starts the session itself with a
// peer whose identity it knows. Config.PrivacyAnswerStrangers gives the old
// "anyone can open a session" behaviour back, at the cost of the above.

const defaultPrivacyEpoch = 15 * time.Minute

type contact struct {
	id       PeerID
	out      []byte // our secret for making tags this contact recognises
	in       []byte // contact's secret for recognising its tags
	nickname string
	kem, dsa []byte
	// fp is the full fingerprint an invite promised for this contact; its
	// keys must match it.
	fp []byte
	// pairing is set between accepting an invite and the first session:
	// we connect as soon as the inviter shows up.
	pairing bool
	// seen is the timestamp of the newest presence packet recognised for
	// this contact (older ones are replays).
	seen uint64
	// Forward-secret offline keys (offline.go): offSend is the key this
	// contact gave us to reach it with; offRecv are the keys we gave it,
	// newest first.
	offSend *offChain
	offRecv []*offChain
	// offAcked: the peer confirmed our newest offline key; until then it
	// is re-sent (offSentAt rate-limits that).
	offAcked  bool
	offSentAt time.Time
	// keysPending: we were the responder of the current session and have
	// not yet seen proof that the peer holds it, so our keys are not sent.
	keysPending bool
}

// invite is a pairing secret we handed out (see CreateInvite).
type invite struct {
	secret  []byte
	expires time.Time
}

const (
	defaultInviteTTL = 24 * time.Hour
	maxInvites       = 64
)

var errAnonymousPeer = errors.New("bitchat: in privacy mode a session with an unrecognised peer would reveal your identity; pair with an invite")

// privacyStrict reports whether this node hides its identity from everyone
// but its contacts.
func (n *Node) privacyStrict() bool {
	return n.privacy != nil && !n.cfg.PrivacyAnswerStrangers
}

// initiateErrLocked reports why a handshake with to must not be started.
func (n *Node) initiateErrLocked(to PeerID) error {
	if n.privacyStrict() {
		if p := n.peers[to]; p != nil && p.anon {
			return errAnonymousPeer
		}
	}
	return nil
}

// liveInvitesLocked returns unexpired invites, dropping expired ones.
func (n *Node) liveInvitesLocked() []*invite {
	now := time.Now()
	var out []*invite
	for k, inv := range n.invites {
		if now.After(inv.expires) {
			delete(n.invites, k)
			continue
		}
		out = append(out, inv)
	}
	return out
}

// handshakeProofLocked returns the message-1 payload that proves to
// contact to that we are one of its contacts, or nil if we hold no secret
// from it.
func (n *Node) handshakeProofLocked(to PeerID, ephemeralKey []byte, initiator, responder PeerID) []byte {
	c := n.contacts[to]
	if c == nil || len(c.in) == 0 {
		return nil
	}
	return protocol.HandshakeProof(c.in, ephemeralKey, initiator, responder)
}

// checkProofLocked reports whether a message-1 payload proves its sender
// is a contact or holds one of our invites (whose key is then returned).
func (n *Node) checkProofLocked(payload, ephemeralKey []byte, initiator, responder PeerID) (inviteKey string, ok bool) {
	if len(payload) != protocol.HandshakeProofSize {
		return "", false
	}
	for _, c := range n.contacts {
		if len(c.out) > 0 && protocol.CheckHandshakeProof(payload, c.out, ephemeralKey, initiator, responder) {
			return "", true
		}
	}
	for _, inv := range n.liveInvitesLocked() {
		if protocol.CheckHandshakeProof(payload, inv.secret, ephemeralKey, initiator, responder) {
			return string(inv.secret), true
		}
	}
	return "", false
}

// CreateInvite returns a one-time invite to show to someone out of band
// (a QR code, a link): protocol.InviteSize bytes holding a pairing secret
// and this node's fingerprint. Whoever accepts it can recognise this node
// and open a session with it, after which the two are contacts. The invite
// expires after ttl (default 24 hours) or once used. Treat it as a secret
// until then.
func (n *Node) CreateInvite(ttl time.Duration) ([]byte, error) {
	if ttl <= 0 {
		ttl = defaultInviteTTL
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	n.mu.Lock()
	if len(n.liveInvitesLocked()) >= maxInvites {
		n.mu.Unlock()
		return nil, errors.New("bitchat: too many open invites")
	}
	n.invites[string(secret)] = &invite{secret: secret, expires: time.Now().Add(ttl)}
	n.mu.Unlock()
	if n.privacyEnabled() {
		go func() { _ = n.announce(nil) }() // put the invite's tag on the air
	}
	return (&protocol.Invite{Secret: secret, Fingerprint: n.id.Public().Fingerprint()}).Encode()
}

// AcceptInvite registers an invite received out of band and returns the
// inviter's peer ID. The session is opened automatically when the inviter is
// (or comes) nearby; its keys must match the invite's fingerprint.
func (n *Node) AcceptInvite(b []byte) (PeerID, error) {
	inv, err := protocol.DecodeInvite(b)
	if err != nil {
		return PeerID{}, errors.New("bitchat: invalid invite")
	}
	id := inv.PeerID()
	if id == n.me {
		return id, errors.New("bitchat: this is your own invite")
	}
	n.mu.Lock()
	p := n.peers[id]
	if p != nil && p.pub != nil && p.pub.Fingerprint() != inv.Fingerprint {
		n.mu.Unlock()
		return id, errors.New("bitchat: the invite does not match the keys known for this peer")
	}
	c := n.contactLocked(id)
	c.in, c.fp, c.pairing = inv.Secret, inv.Fingerprint[:], true
	online := p != nil && p.online
	n.mu.Unlock()
	n.events.push(ContactsChanged{})
	if online {
		return id, n.Connect(id)
	}
	return id, nil
}

type privacyState struct {
	key   []byte
	epoch uint32
	// lastTS is the timestamp of our last presence packet. They must be
	// strictly increasing: contacts drop one that is not newer than the
	// last they saw, as a replay.
	lastTS uint64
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

// onSessionLocked records the peer as a contact and hands it our keys
// (see sessionKeysLocked): at once if we initiated the session (the peer
// established it before us), otherwise once the peer has shown it holds the
// session (sessionKeyUpkeepLocked).
func (n *Node) onSessionLocked(id PeerID, sess *noise.Session, initiator bool) []outFrame {
	c := n.contactLocked(id)
	c.pairing = false
	if pub := sess.Remote(); pub != nil {
		c.kem, c.dsa = pub.KEMKey(), pub.SigningKey()
	}
	if p := n.peers[id]; p != nil && p.nickname != "" {
		c.nickname = p.nickname
	}
	n.events.push(ContactsChanged{}) // a new contact, or its keys or pairing state
	if !initiator {
		c.keysPending = true
		return nil
	}
	return n.sessionKeysLocked(id, c, sess)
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
	n.events.push(ContactsChanged{})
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
	n.mu.Lock()
	addr := n.curAddr() // read once: the tags and the sender field must agree
	ts := max(nowMillis(), n.privacy.lastTS+1)
	n.privacy.lastTS = ts
	epoch := n.privacy.epoch
	var tags [][8]byte
	for _, c := range n.contacts {
		if c.out != nil {
			tags = append(tags, protocol.RecognitionTag(c.out, epoch, addr, ts))
		}
	}
	for _, inv := range n.liveInvitesLocked() {
		tags = append(tags, protocol.RecognitionTag(inv.secret, epoch, addr, ts))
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
	pkt, err := n.newPacketAt(protocol.TypeAnnounceV2, nil, payload, false, ts)
	if err != nil {
		return nil, err
	}
	pkt.Sender = addr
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
		if slices.Contains(a.Tags, protocol.RecognitionTag(c.in, a.Epoch, addr, pkt.Timestamp)) {
			match = c
			break
		}
	}
	if match != nil {
		// The tag covers the timestamp, so this packet is genuine; but an
		// older one than we already saw is a replay (e.g. to pull this
		// contact's route onto the replayer's link).
		if pkt.Timestamp <= match.seen {
			n.mu.Unlock()
			return
		}
		match.seen = pkt.Timestamp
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
	p.originTTL = protocol.MaxTTL
	if outerTTL == protocol.MaxTTL {
		k := ingress
		p.direct = &k
		p.heardOn(k, time.Now())
		if !wasOnline && !n.isHubLinkLocked(ingress) && time.Since(n.lastIntro[ingress]) > introInterval {
			n.lastIntro[ingress] = time.Now()
			introduce = true
		}
	}
	info := n.peerInfoLocked(p)
	pair := match != nil && match.pairing
	var outs []outFrame
	if !wasOnline {
		outs = n.peerAppearedLocked(key)
	}
	n.mu.Unlock()
	n.transmit(outs)

	if introduce {
		go func() { _ = n.announce(&ingress) }()
	}
	if !wasOnline {
		n.events.push(PeerJoined{Peer: info})
	}
	if pair {
		go func() { _ = n.Connect(key) }() // the inviter is here: finish pairing
	}
}

type contactExport struct {
	ID       PeerID        `json:"id"`
	Out      []byte        `json:"out,omitempty"`
	In       []byte        `json:"in,omitempty"`
	Nickname string        `json:"nickname,omitempty"`
	KEM      []byte        `json:"kem,omitempty"`
	DSA      []byte        `json:"dsa,omitempty"`
	FP       []byte        `json:"fp,omitempty"`
	Pairing  bool          `json:"pairing,omitempty"`
	OffSend  *chainExport  `json:"offSend,omitempty"`
	OffRecv  []chainExport `json:"offRecv,omitempty"`
}

// chainExport is one offline key at the hour it had been stepped to.
type chainExport struct {
	Gen     [8]byte   `json:"gen"`
	Epoch   uint32    `json:"epoch"`
	Key     []byte    `json:"key"`
	EraseAt time.Time `json:"eraseAt,omitempty"`
}

func exportChain(c *offChain) chainExport {
	return chainExport{Gen: c.gen, Epoch: c.epoch, Key: append([]byte(nil), c.key...), EraseAt: c.eraseAt}
}

func importChain(e chainExport) *offChain {
	return &offChain{gen: e.Gen, epoch: e.Epoch, key: append([]byte(nil), e.Key...), eraseAt: e.EraseAt}
}

// ExportContacts serialises contacts with their secrets (store it
// encrypted): privacy-mode recognition secrets and the forward-secret
// offline keys. Save it whenever a session was established and when going
// to the background, and restore it with ImportContacts before Start.
// Without it, offline messages sent to this node under the lost keys cannot
// be read (the next live session issues new ones).
func (n *Node) ExportContacts() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.advanceOfflineLocked(time.Now()) // never write out keys that should be gone
	var out []contactExport
	for _, c := range n.contacts {
		e := contactExport{ID: c.id, Out: c.out, In: c.in, Nickname: c.nickname, KEM: c.kem, DSA: c.dsa, FP: c.fp, Pairing: c.pairing}
		if c.offSend != nil {
			s := exportChain(c.offSend)
			e.OffSend = &s
		}
		for _, r := range c.offRecv {
			e.OffRecv = append(e.OffRecv, exportChain(r))
		}
		out = append(out, e)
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
		c := &contact{id: e.ID, out: e.Out, in: e.In, nickname: e.Nickname, kem: e.KEM, dsa: e.DSA, fp: e.FP, pairing: e.Pairing}
		if e.OffSend != nil && len(e.OffSend.Key) == 32 {
			c.offSend = importChain(*e.OffSend)
		}
		for _, r := range e.OffRecv {
			if len(r.Key) == 32 && len(c.offRecv) < maxOfflineRecv {
				c.offRecv = append(c.offRecv, importChain(r))
			}
		}
		n.contacts[e.ID] = c
		if p := n.peers[e.ID]; p == nil && len(e.KEM) > 0 {
			if pub, err := identity.NewPublicIdentity(e.KEM, e.DSA); err == nil && pub.PeerID() == e.ID {
				n.peers[e.ID] = &peer{id: e.ID, pub: pub, nickname: e.Nickname}
			}
		}
	}
	n.advanceOfflineLocked(time.Now()) // a backup may be older than the retention window
	return nil
}
