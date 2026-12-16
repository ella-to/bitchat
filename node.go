// Package bitchat is a portable Go implementation of a bitchat-style
// Bluetooth mesh chat protocol with post-quantum cryptography:
//
//   - key exchange / encryption: ML-KEM-768 (FIPS 203) in a Noise-style
//     pqXX handshake, ChaCha20-Poly1305 transport encryption;
//   - signatures: ML-DSA-65 (FIPS 204) on announces, public messages and
//     inside the handshake.
//
// A Node runs the mesh (flood routing with TTL, duplicate suppression,
// fragmentation, peer discovery and end-to-end sessions) over any number of
// transports (Bluetooth LE, LAN UDP, in-memory). Typical use:
//
//	id, _ := identity.LoadOrCreate("bitchat.id")
//	bt, _ := ble.New(ble.Config{})
//	node, _ := bitchat.New(bitchat.Config{Identity: id, Nickname: "ali", Transports: []transport.Transport{bt}})
//	node.Start()
//	go func() { for ev := range node.Events() { ... } }()
//	node.SendPublic("hello mesh")
//	node.SendPrivate(peerID, "hello you")
package bitchat

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
)

// PeerID is a mesh peer identifier (first 8 bytes of the identity
// fingerprint).
type PeerID = protocol.PeerID

// ParsePeerID parses a hex peer ID.
func ParsePeerID(s string) (PeerID, error) { return protocol.ParsePeerID(s) }

// MaxMessageLen bounds the UTF-8 size of a chat message.
const MaxMessageLen = 32 * 1024

const (
	// maxPeers caps the peer table; the least recently seen offline peer
	// is evicted first (identities are cheap to mint, so this bounds memory).
	maxPeers = 2048
	// forgetPeerAfter drops offline peers without a session.
	forgetPeerAfter = 24 * time.Hour
)

// evictPeerLocked makes room in the peer table, preferring offline peers.
func (n *Node) evictPeerLocked() {
	var victim *peer
	for _, p := range n.peers {
		if p.pinned {
			continue
		}
		if victim == nil || (!p.online && victim.online) ||
			(p.online == victim.online && p.lastSeen.Before(victim.lastSeen)) {
			victim = p
		}
	}
	if victim != nil {
		delete(n.peers, victim.id)
		n.dropSessionLocked(victim.id)
	}
}

// Config configures a Node. Only Identity is required.
type Config struct {
	Identity   *identity.Identity
	Nickname   string
	Transports []transport.Transport

	// AnnounceInterval is the period of signed presence announces
	// (default 30s; each announce is ~6.5 KB because of PQ key sizes).
	AnnounceInterval time.Duration
	// PeerTimeout marks a peer offline when nothing was heard from it
	// (default 3 x AnnounceInterval).
	PeerTimeout time.Duration
	// DisableMessageSigning skips the 3309-byte ML-DSA signature on public
	// messages and files (announces and leaves are always signed).
	DisableMessageSigning bool
	// RejectUnsigned drops public, channel and group messages and files
	// that do not carry a valid signature, instead of delivering them with
	// Verified == false. Without a signature anyone can write a message
	// under any sender's name, so messaging apps should enable this unless
	// they talk to peers that do not sign (privacy mode, or
	// DisableMessageSigning).
	RejectUnsigned bool
	// PrivateOnly refuses what others post in public (public messages,
	// channels, files and voice): it is not delivered, relayed, kept or
	// served. For apps and relays that carry only end-to-end encrypted
	// messages. Announces, sessions, envelopes and groups go on as usual.
	PrivateOnly bool
	// MaxFrameSize: frames larger than this are fragmented (default
	// protocol.DefaultFrameSize).
	MaxFrameSize int
	// FragmentChunk is the payload carried per fragment
	// (default protocol.DefaultFragmentChunk).
	FragmentChunk int
	// RelayJitter is the maximum random delay before relaying (default
	// 80ms), which desynchronises neighbours re-broadcasting the same
	// packet.
	RelayJitter time.Duration
	// HandshakeTimeout bounds a pqXX handshake (default 30s).
	HandshakeTimeout time.Duration
	// MaxClockSkew drops packets timestamped further than this in the
	// future (default 10 minutes; negative disables timestamp checks).
	MaxClockSkew time.Duration
	// SyncWindow is how long broadcast packets are kept for gossip sync
	// and the maximum accepted packet age (default 30 minutes).
	SyncWindow time.Duration
	// SyncInterval is how often neighbours exchange sync filters
	// (default 30s; negative disables gossip sync).
	SyncInterval time.Duration
	// MaxSyncItems bounds the gossip sync store (default 1000).
	MaxSyncItems int
	// MaxSyncBytes bounds the gossip sync store's total size (default
	// 16 MiB); the oldest items go first.
	MaxSyncBytes int
	// RekeyInterval / RekeyMessages control how often session keys are
	// ratcheted (defaults: noise.DefaultRekeyInterval / DefaultRekeyMessages).
	RekeyInterval time.Duration
	RekeyMessages uint64
	// SessionMaxAge triggers a fresh pqXX handshake (new ML-KEM exchange,
	// post-compromise security) for sessions older than this (default 24h).
	SessionMaxAge time.Duration
	// Courier makes this node store envelopes for offline peers and deliver
	// them when they come back (enable on always-on nodes and relays).
	Courier bool
	// DisableCourier stops this node from sending envelopes to offline
	// peers (messages then wait for a live session instead).
	DisableCourier bool
	// CourierTTL is how long our envelopes stay deliverable (default and
	// maximum 24h).
	CourierTTL time.Duration
	// RequireOfflineForwardSecrecy only sends offline messages under a
	// forward-secret offline key (handed over in a live session with that
	// peer). Without it, a peer we never had a session with gets an envelope
	// sealed to its long-term key, which stays readable to whoever steals
	// that key later; with it, such a message waits for a session instead.
	RequireOfflineForwardSecrecy bool
	// Privacy enables rotating ephemeral addresses and identity-free
	// presence (see privacy.go). It disables broadcast signatures, signed
	// leaves and sending courier envelopes, which would reveal identity.
	Privacy bool
	// PrivacyEpoch is how often the address rotates (default 15 minutes).
	PrivacyEpoch time.Duration
	// PrivacyAnswerStrangers lets anyone open a session with a privacy-mode
	// node. By default such a node only answers handshakes from contacts
	// (and invites): the responder of a handshake identifies itself first,
	// so answering strangers reveals who is behind the rotating address to
	// anyone who asks. Leave it off unless reachability matters more.
	PrivacyAnswerStrangers bool
	// TTL is the hop limit of packets this node originates (default
	// protocol.MaxTTL = 7; 1 reaches direct neighbours only). Change it at
	// runtime with SetTTL.
	TTL uint8
	// Routes is how private messages find their way to peers in reach over
	// several transports. Change it at runtime with SetRoutes.
	Routes Routes
	// Transparent makes this node relay without spending hops: frames are
	// forwarded with their TTL unchanged, so peers on either side see each
	// other as direct neighbours. Meant for internet relays, which then
	// behave like one big radio neighbourhood; duplicate suppression still
	// stops loops. Do not enable it on ordinary mesh nodes.
	Transparent bool
	// VoiceTTL limits how far public voice travels (default 3 hops).
	VoiceTTL uint8
	// Capabilities are extra announce capability bits (protocol.Cap*).
	Capabilities uint64
	// Logger receives debug logs (default: discard).
	Logger *slog.Logger
	// Activity, if set, is told what the node does with each packet
	// (received, duplicate, relayed, hop limit reached, rejected, held,
	// carried, handed over). It is called on the node's goroutines, so it
	// must return quickly and must not call back into the node.
	Activity func(Activity)
}

func (c *Config) setDefaults() {
	if c.AnnounceInterval <= 0 {
		c.AnnounceInterval = 30 * time.Second
	}
	if c.PeerTimeout <= 0 {
		c.PeerTimeout = 3 * c.AnnounceInterval
	}
	if c.MaxFrameSize <= 0 {
		c.MaxFrameSize = protocol.DefaultFrameSize
	}
	if c.FragmentChunk <= 0 {
		c.FragmentChunk = protocol.DefaultFragmentChunk - protocol.DefaultFrameSize + c.MaxFrameSize
	}
	if c.RelayJitter <= 0 {
		c.RelayJitter = 80 * time.Millisecond
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 30 * time.Second
	}
	if c.MaxClockSkew == 0 {
		c.MaxClockSkew = 10 * time.Minute
	}
	if c.SyncWindow <= 0 {
		c.SyncWindow = 30 * time.Minute
	}
	if c.SyncInterval == 0 {
		c.SyncInterval = 30 * time.Second
	}
	if c.MaxSyncItems <= 0 {
		c.MaxSyncItems = 1000
	}
	if c.MaxSyncBytes <= 0 {
		c.MaxSyncBytes = 16 << 20
	}
	if c.CourierTTL <= 0 || c.CourierTTL > maxCourierTTL {
		c.CourierTTL = maxCourierTTL
	}
	c.Capabilities |= protocol.CapTransfer
	if c.Courier {
		c.Capabilities |= protocol.CapCourier
	}
	if c.PrivacyEpoch < time.Second {
		c.PrivacyEpoch = defaultPrivacyEpoch
	}
	if c.Privacy {
		c.DisableMessageSigning = true
		c.DisableCourier = true
	}
	if c.TTL == 0 {
		c.TTL = protocol.MaxTTL
	}
	if c.VoiceTTL == 0 || c.VoiceTTL > protocol.MaxTTL {
		c.VoiceTTL = 3
	}
	if c.SessionMaxAge <= 0 {
		c.SessionMaxAge = 24 * time.Hour
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
}

// PeerInfo is a snapshot of a known peer.
type PeerInfo struct {
	ID          PeerID
	Nickname    string
	Fingerprint string // hex SHA-256 identity fingerprint
	Online      bool
	Direct      bool // currently a direct (one-hop) neighbour
	// Capabilities advertised by the peer (protocol.CapCourier, CapRelay).
	Capabilities uint64
	// Anonymous peers are privacy-mode nodes we cannot recognise: ID is
	// their current ephemeral address and there is no fingerprint.
	Anonymous  bool
	LastSeen   time.Time
	HasSession bool // an established post-quantum session exists
}

// Node is a mesh participant. All methods are safe for concurrent use.
type Node struct {
	cfg Config
	id  *identity.Identity
	me  PeerID
	log *slog.Logger

	mu       sync.Mutex
	nickname string
	links    map[linkKey]*link
	peers    map[PeerID]*peer
	sessions map[PeerID]*session
	// earlyBytes is the size of all encrypted packets held for running
	// handshakes (session.early).
	earlyBytes int
	groups     map[GroupID]*group
	channels   map[string]bool
	bursts     map[burstKey]*burstState
	contacts   map[PeerID]*contact
	invites    map[string]*invite // open invites, by secret
	privacy    *privacyState      // nil unless Config.Privacy
	started    bool
	closed     bool
	nextAnn    time.Time
	nextSync   time.Time
	// lastSyncResp rate-limits answers to sync requests per link.
	lastSyncResp map[linkKey]time.Time
	// lastIntro rate-limits reply announces per link.
	lastIntro map[linkKey]time.Time
	// routedAcks tracks source-routed sends awaiting a delivery receipt;
	// routeSuppressed disables source routing to a peer for a while.
	routedAcks      map[string]*routedSend
	routeSuppressed map[PeerID]time.Time
	// routes is Config.Routes as it is now; deliveries, by message ID, are
	// the messages it sends on until their receipt comes (delivery.go).
	routes     Routes
	deliveries map[string]*delivery
	// aliases maps wire addresses to identities (see address.go).
	aliases map[PeerID]PeerID
	addr    atomic.Pointer[addrState]
	// Files on their way (transfer.go) and pings awaiting an answer
	// (quality.go).
	outgoing      map[PeerID][]*outTransfer
	incoming      map[inKey]*inTransfer
	transferClock bool // transferTick is due
	pings         map[[protocol.PingNonceSize]byte]pingSent

	// parked holds signed broadcasts waiting for their sender's keys.
	parked      map[PeerID][]parkedPacket
	parkedCount int
	// earlyGroup holds group broadcasts waiting for their key (groups.go).
	earlyGroup      []earlyGroupPacket
	earlyGroupBytes int
	ttl             atomic.Uint32 // hop limit of originated packets (Config.TTL)
	leaving         atomic.Bool   // Close has begun: no more announces

	transports []transport.Transport
	seen       *dedup
	syncs      *syncStore
	couriers   *courierStore // nil unless Config.Courier
	delivered  *dedup        // private message IDs already delivered (per sender)
	content    *dedup        // broadcasts already delivered, by content (any encoding)
	reasm      *protocol.Reassembler
	events     *eventQueue
	stop       chan struct{}
	wg         sync.WaitGroup
}

type linkKey struct {
	t  transport.Transport
	id transport.LinkID
}

type link struct {
	key  linkKey
	info transport.LinkInfo
}

type peer struct {
	id       PeerID // stable identity
	addr     PeerID // current wire address if different from id (privacy mode)
	nickname string
	pub      *identity.PublicIdentity
	lastSeen time.Time
	direct   *linkKey // link its last announce reached us on first, unrelayed
	// heard is when each link last carried something from this peer that
	// nobody relayed. It comes from packet headers, which anyone can
	// write, so it only ever adds links to direct (see linksToLocked).
	heard map[linkKey]time.Time
	// proven holds the links that answered a ping, quality what was
	// measured on the best of them (quality.go).
	proven           map[linkKey]linkProof
	quality          LinkQuality
	rateAt, rateTold time.Time
	originTTL        uint8 // TTL the peer's packets start with (from its announce)
	online           bool
	caps             uint64
	neighbors        []PeerID // from the peer's last announce (topology)
	annTS            uint64   // timestamp of the newest announce seen
	pinned           bool     // added with AddPeer: never forgotten
	// anon marks a privacy-mode presence we could not recognise: id is its
	// current ephemeral address and whoever proves an identity there in a
	// handshake is accepted. Never set on an identity (pub != nil).
	anon bool
}

// New creates a node. Call Start to begin operating.
func New(cfg Config) (*Node, error) {
	if cfg.Identity == nil {
		return nil, errors.New("bitchat: Config.Identity is required")
	}
	if len(cfg.Nickname) > protocol.MaxNicknameLen || !utf8.ValidString(cfg.Nickname) {
		return nil, errors.New("bitchat: invalid nickname")
	}
	cfg.setDefaults()
	n := &Node{
		cfg:             cfg,
		id:              cfg.Identity,
		me:              cfg.Identity.PeerID(),
		log:             cfg.Logger,
		nickname:        cfg.Nickname,
		links:           map[linkKey]*link{},
		peers:           map[PeerID]*peer{},
		sessions:        map[PeerID]*session{},
		lastIntro:       map[linkKey]time.Time{},
		aliases:         map[PeerID]PeerID{},
		parked:          map[PeerID][]parkedPacket{},
		groups:          map[GroupID]*group{},
		channels:        map[string]bool{},
		bursts:          map[burstKey]*burstState{},
		contacts:        map[PeerID]*contact{},
		invites:         map[string]*invite{},
		routedAcks:      map[string]*routedSend{},
		routeSuppressed: map[PeerID]time.Time{},
		deliveries:      map[string]*delivery{},
		transports:      append([]transport.Transport(nil), cfg.Transports...),
		seen:            newDedup(max(16384, 4*cfg.MaxSyncItems), cfg.SyncWindow+cfg.MaxClockSkew),
		syncs:           newSyncStore(cfg.MaxSyncItems, cfg.MaxSyncBytes, cfg.SyncWindow),
		lastSyncResp:    map[linkKey]time.Time{},
		delivered:       newDedup(65536, maxCourierTTL+2*time.Hour),
		content:         newDedup(max(16384, 4*cfg.MaxSyncItems), cfg.SyncWindow+cfg.MaxClockSkew),
		reasm:           protocol.NewReassembler(),
		outgoing:        map[PeerID][]*outTransfer{},
		incoming:        map[inKey]*inTransfer{},
		pings:           map[[protocol.PingNonceSize]byte]pingSent{},
		events:          newEventQueue(10000),
		stop:            make(chan struct{}),
	}
	n.ttl.Store(uint32(cfg.TTL))
	n.SetRoutes(cfg.Routes)
	if cfg.Courier {
		n.couriers = newCourierStore()
	}
	n.initPrivacy()
	if n.nickname == "" {
		n.nickname = "anon" + n.me.String()[:4]
	}
	return n, nil
}

// ID returns this node's peer ID.
func (n *Node) ID() PeerID { return n.me }

// Identity returns this node's identity.
func (n *Node) Identity() *identity.Identity { return n.id }

// Fingerprint returns this node's hex identity fingerprint.
func (n *Node) Fingerprint() string { return n.id.Public().FingerprintHex() }

// Events returns the event stream. It is closed by Close.
func (n *Node) Events() <-chan Event { return n.events.ch }

// Nickname returns the current nickname.
func (n *Node) Nickname() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.nickname
}

// SetNickname changes the nickname and re-announces.
func (n *Node) SetNickname(nick string) error {
	if len(nick) > protocol.MaxNicknameLen || !utf8.ValidString(nick) || nick == "" {
		return errors.New("bitchat: invalid nickname")
	}
	n.mu.Lock()
	n.nickname = nick
	n.mu.Unlock()
	return n.announce(nil)
}

// TTL returns the hop limit of packets this node originates.
func (n *Node) TTL() uint8 { return uint8(n.ttl.Load()) }

// SetTTL changes the hop limit of packets this node originates (1-255) and
// re-announces, so neighbours learn the new value.
func (n *Node) SetTTL(ttl uint8) error {
	if ttl == 0 {
		return errors.New("bitchat: TTL must be at least 1")
	}
	if n.ttl.Swap(uint32(ttl)) == uint32(ttl) {
		return nil
	}
	n.mu.Lock()
	started, closed := n.started, n.closed
	n.mu.Unlock()
	if !started || closed {
		return nil
	}
	return n.announce(nil)
}

// Start starts all transports and the maintenance loop.
func (n *Node) Start() error {
	n.mu.Lock()
	if n.started || n.closed {
		n.mu.Unlock()
		return errors.New("bitchat: already started or closed")
	}
	n.started = true
	n.nextAnn = time.Now().Add(n.jittered(n.cfg.AnnounceInterval))
	n.nextSync = time.Now().Add(n.jittered(n.cfg.SyncInterval))
	ts := append([]transport.Transport(nil), n.transports...)
	n.mu.Unlock()

	for _, t := range ts {
		if err := t.Start(handler{n}); err != nil {
			return fmt.Errorf("bitchat: start %s: %w", t.Name(), err)
		}
	}
	n.wg.Add(1)
	go n.maintenance()
	return nil
}

// AddTransport adds and (if the node is running) starts a transport.
func (n *Node) AddTransport(t transport.Transport) error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return transport.ErrClosed
	}
	n.transports = append(n.transports, t)
	started := n.started
	n.mu.Unlock()
	if started {
		return t.Start(handler{n})
	}
	return nil
}

// Close sends a signed leave, stops transports and closes Events.
func (n *Node) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	hadLinks := len(n.links) > 0
	started := n.started
	n.mu.Unlock()

	// From here on we must not announce again: receivers ignore a leave
	// that is older than the sender's latest announce (replay protection).
	n.leaving.Store(true)
	if started && hadLinks && !n.privacyEnabled() {
		if pkt, err := n.newSigned(protocol.TypeLeave, nil, nil); err == nil {
			n.sendOwn(pkt)
			time.Sleep(150 * time.Millisecond) // let transports flush
		}
	}

	n.mu.Lock()
	n.closed = true
	ts := n.transports
	n.mu.Unlock()
	close(n.stop)
	var errs []error
	for _, t := range ts {
		if err := t.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	n.wg.Wait()
	n.events.close()
	return errors.Join(errs...)
}

// Peers returns a snapshot of all known peers.
func (n *Node) Peers() []PeerInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]PeerInfo, 0, len(n.peers))
	for _, p := range n.peers {
		out = append(out, n.peerInfoLocked(p))
	}
	return out
}

// Peer returns information about one peer.
func (n *Node) Peer(id PeerID) (PeerInfo, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	p, ok := n.peers[id]
	if !ok {
		return PeerInfo{}, false
	}
	return n.peerInfoLocked(p), true
}

func (n *Node) peerInfoLocked(p *peer) PeerInfo {
	info := PeerInfo{ID: p.id, Nickname: p.nickname, Online: p.online, LastSeen: p.lastSeen, Capabilities: p.caps, Anonymous: p.pub == nil}
	if p.pub != nil {
		info.Fingerprint = p.pub.FingerprintHex()
	}
	if p.direct != nil {
		_, info.Direct = n.links[*p.direct]
	}
	if s := n.sessions[p.id]; s != nil && s.sess != nil {
		info.HasSession = true
	}
	return info
}

// SendPublic broadcasts a chat message to the whole mesh.
func (n *Node) SendPublic(text string) error {
	if len(text) == 0 || len(text) > MaxMessageLen || !utf8.ValidString(text) {
		return errors.New("bitchat: invalid message")
	}
	pkt, err := n.newPacket(protocol.TypeMessage, nil, []byte(text), !n.cfg.DisableMessageSigning)
	if err != nil {
		return err
	}
	return n.sendOwn(pkt)
}

// SendPublicFile broadcasts a file (max protocol.MaxFileSize).
func (n *Node) SendPublicFile(name, mime string, data []byte) (string, error) {
	f := protocol.File{ID: newMessageID(), Name: name, MIME: mime, Content: data}
	b, err := f.Encode()
	if err != nil {
		return "", err
	}
	pkt, err := n.newPacket(protocol.TypeFileTransfer, nil, b, !n.cfg.DisableMessageSigning)
	if err != nil {
		return "", err
	}
	return f.ID, n.sendOwn(pkt)
}

// SendPrivate sends an end-to-end encrypted message. If no session exists
// one is negotiated first (the message is queued meanwhile). The returned
// ID is echoed in Delivered / ReadReceipt events.
func (n *Node) SendPrivate(to PeerID, text string) (string, error) {
	return n.SendPrivateID(to, newMessageID(), text)
}

// MaxMessageIDLen bounds caller-chosen message and file IDs.
const MaxMessageIDLen = 64

func validMessageID(id string) error {
	if id == "" || len(id) > MaxMessageIDLen || !utf8.ValidString(id) {
		return errors.New("bitchat: invalid message ID")
	}
	return nil
}

// SendPrivateID is SendPrivate with a caller-chosen message ID, so an
// application can resend a message idempotently (receivers acknowledge
// and deduplicate by ID).
func (n *Node) SendPrivateID(to PeerID, msgID, text string) (string, error) {
	if len(text) == 0 || len(text) > MaxMessageLen || !utf8.ValidString(text) {
		return "", errors.New("bitchat: invalid message")
	}
	if err := validMessageID(msgID); err != nil {
		return "", err
	}
	m := protocol.PrivateMessage{ID: msgID, Content: text}
	b, err := m.Encode()
	if err != nil {
		return "", err
	}
	return m.ID, n.sendEncrypted(to, protocol.NoisePrivateMessage, b, m.ID)
}

// SendPrivateFile sends an end-to-end encrypted file. To a peer that is
// online it travels in parts, with TransferProgress events (transfer.go);
// data must not change until Delivered.
func (n *Node) SendPrivateFile(to PeerID, name, mime string, data []byte) (string, error) {
	return n.SendPrivateFileID(to, newMessageID(), name, mime, data)
}

// SendPrivateFileID is SendPrivateFile with a caller-chosen file ID.
func (n *Node) SendPrivateFileID(to PeerID, fileID, name, mime string, data []byte) (string, error) {
	f := protocol.File{ID: fileID, Name: name, MIME: mime, Content: data}
	return fileID, n.SendPrivateFileOf(to, f)
}

// SendPrivateFileOf sends a file with all that can be said about it
// (File.Meta); its ID must be set.
func (n *Node) SendPrivateFileOf(to PeerID, f protocol.File) error {
	if err := validMessageID(f.ID); err != nil {
		return err
	}
	if len(f.Content) > protocol.MaxFileSize || len(f.Meta) > protocol.MaxFileMeta {
		return protocol.ErrTooLarge
	}
	if taken, err := n.startTransfer(to, &f); taken {
		return err
	}
	b, err := f.Encode()
	if err != nil {
		return err
	}
	return n.sendEncrypted(to, protocol.NoisePrivateFile, b, f.ID)
}

// SendReadReceipt tells a peer that a private message was read.
func (n *Node) SendReadReceipt(to PeerID, messageID string) error {
	return n.sendEncrypted(to, protocol.NoiseReadReceipt, []byte(messageID), "")
}

// SendData sends opaque, end-to-end encrypted application bytes.
func (n *Node) SendData(to PeerID, data []byte) error {
	if len(data) > protocol.MaxFileSize {
		return protocol.ErrTooLarge
	}
	return n.sendEncrypted(to, protocol.NoiseAppData, data, "")
}

// Connect proactively establishes a session with a peer.
func (n *Node) Connect(to PeerID) error {
	if to == n.me {
		return errors.New("bitchat: cannot connect to self")
	}
	n.mu.Lock()
	if err := n.initiateErrLocked(to); err != nil {
		n.mu.Unlock()
		return err
	}
	outs := n.ensureSessionLocked(to)
	n.mu.Unlock()
	n.transmit(outs)
	return nil
}

// ---------------------------------------------------------------------------
// packet construction and sending

func newMessageID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func nowMillis() uint64 { return uint64(time.Now().UnixMilli()) }

func (n *Node) newPacket(t protocol.MessageType, to *PeerID, payload []byte, sign bool) (*protocol.Packet, error) {
	return n.newPacketAt(t, to, payload, sign, nowMillis())
}

// newPacketAt is newPacket with a timestamp chosen by the caller, for
// payloads that were encrypted with the timestamp as associated data.
func (n *Node) newPacketAt(t protocol.MessageType, to *PeerID, payload []byte, sign bool, ts uint64) (*protocol.Packet, error) {
	pkt := &protocol.Packet{
		Type:      t,
		TTL:       n.TTL(),
		Timestamp: ts,
		Sender:    n.curAddr(),
		Recipient: to,
		Payload:   payload,
	}
	if sign {
		if err := n.id.SignPacket(pkt); err != nil {
			return nil, err
		}
	}
	return pkt, nil
}

func (n *Node) newSigned(t protocol.MessageType, to *PeerID, payload []byte) (*protocol.Packet, error) {
	return n.newPacket(t, to, payload, true)
}

type outFrame struct {
	key   linkKey
	frame []byte
	of    *mark // the message it carries, if someone waits to hear that it left
}

// sendOwn encodes, fragments if necessary, and transmits a packet we
// originate.
func (n *Node) sendOwn(pkt *protocol.Packet) error {
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return err
	}
	n.mu.Lock()
	var outs []outFrame
	for _, f := range frames {
		outs = append(outs, n.routeLocked(f, pkt.Recipient, nil)...)
	}
	n.mu.Unlock()
	n.transmit(outs)
	return nil
}

// encodeOwn returns the frames to send for pkt (one, or its fragments),
// marking them all as seen so echoes are dropped.
func (n *Node) encodeOwn(pkt *protocol.Packet) ([][]byte, error) {
	frame, err := pkt.Marshal()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	n.seen.add(protocol.FrameID(frame), now)
	n.syncs.add(pkt, frame)
	if len(frame) <= n.cfg.MaxFrameSize {
		return [][]byte{frame}, nil
	}
	frags, err := protocol.Split(pkt, frame, n.cfg.FragmentChunk)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(frags))
	for _, f := range frags {
		b, err := f.Marshal()
		if err != nil {
			return nil, err
		}
		n.seen.add(protocol.FrameID(b), now)
		out = append(out, b)
	}
	return out, nil
}

// routeLocked picks the links a frame goes out on. Directed frames go only
// to the recipient's links when it is a direct neighbour; everything else is
// flooded to all links except the ingress (unless the ingress is shared).
func (n *Node) routeLocked(frame []byte, to *PeerID, ingress *linkKey) []outFrame {
	if to != nil {
		if ks := n.linksToLocked(n.peers[n.resolveLocked(*to)], ingress); len(ks) > 0 {
			outs := make([]outFrame, len(ks))
			for i, k := range ks {
				outs[i] = outFrame{key: k, frame: frame}
			}
			return outs
		}
	}
	outs := make([]outFrame, 0, len(n.links))
	for k, l := range n.links {
		if ingress != nil && k == *ingress && !l.info.Shared {
			continue
		}
		outs = append(outs, outFrame{key: k, frame: frame})
	}
	return outs
}

func (n *Node) transmit(outs []outFrame) {
	var left []Sent // one for each message
	for _, o := range outs {
		if err := o.key.t.Send(o.key.id, o.frame); err != nil {
			n.log.Debug("send failed", "transport", o.key.t.Name(), "link", o.key.id, "err", err)
			continue
		}
		if o.of == nil {
			continue
		}
		i := slices.IndexFunc(left, func(s Sent) bool { return s.MessageID == o.of.id && s.PeerID == o.of.to })
		if i < 0 {
			i = len(left)
			left = append(left, Sent{PeerID: o.of.to, MessageID: o.of.id})
		}
		if name := o.key.t.Name(); !slices.Contains(left[i].Transports, name) {
			left[i].Transports = append(left[i].Transports, name)
		}
	}
	for _, s := range left {
		n.events.push(s)
	}
}

func (n *Node) jittered(d time.Duration) time.Duration {
	j := d / 5
	if j <= 0 {
		return d
	}
	return d - j + mrand.N(2*j)
}

// ---------------------------------------------------------------------------
// announces and maintenance

func (n *Node) buildAnnounce() (*protocol.Packet, error) {
	n.mu.Lock()
	a := protocol.Announcement{
		Capabilities: n.cfg.Capabilities,
		Nickname:     n.nickname,
		KEMKey:       n.id.Public().KEMKey(),
		SigningKey:   n.id.Public().SigningKey(),
		TTL:          n.TTL(),
	}
	for _, id := range n.neighborsLocked() {
		a.Neighbors = append(a.Neighbors, n.addressOfLocked(id))
	}
	n.mu.Unlock()
	payload, err := a.Encode()
	if err != nil {
		return nil, err
	}
	return n.newSigned(protocol.TypeAnnounce, nil, payload)
}

// announce sends our presence on one link (or all when only is nil): a
// signed announce, or identity-free AnnounceV2 in privacy mode.
func (n *Node) announce(only *linkKey) error {
	if n.leaving.Load() {
		return nil // we said goodbye; a later announce would undo it
	}
	build := n.buildAnnounce
	if n.privacyEnabled() {
		build = n.buildAnnounceV2
	}
	pkt, err := build()
	if err != nil {
		return err
	}
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return err
	}
	n.mu.Lock()
	var outs []outFrame
	for _, f := range frames {
		if only != nil {
			if _, ok := n.links[*only]; ok {
				outs = append(outs, outFrame{key: *only, frame: f})
			}
			continue
		}
		outs = append(outs, n.routeLocked(f, nil, nil)...)
	}
	n.mu.Unlock()
	n.transmit(outs)
	return nil
}

func (n *Node) maintenance() {
	defer n.wg.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-n.stop:
			return
		case now := <-tick.C:
			n.mu.Lock()
			due := now.After(n.nextAnn) && len(n.links) > 0
			if due {
				n.nextAnn = now.Add(n.jittered(n.cfg.AnnounceInterval))
			}
			for id, p := range n.peers {
				if p.online && now.Sub(p.lastSeen) > n.cfg.PeerTimeout {
					p.online = false
					p.direct, p.heard = nil, nil
					n.events.push(PeerLeft{PeerID: p.id, Nickname: p.nickname, TimedOut: true})
				}
				if !p.online && p.pub == nil {
					delete(n.peers, id) // anonymous presence that went away
					continue
				}
				if !p.online && !p.pinned && now.Sub(p.lastSeen) > forgetPeerAfter {
					if s := n.sessions[id]; s == nil || (s.sess == nil && len(s.pending) == 0) {
						delete(n.peers, id)
						n.dropSessionLocked(id)
					}
				}
			}
			outs := n.expireHandshakesLocked(now)
			outs = append(outs, n.expireRoutesLocked(now)...)
			outs = append(outs, n.expireDeliveriesLocked(now)...)
			n.advanceOfflineLocked(now)
			n.expireTransfersLocked(now)
			n.mu.Unlock()
			n.transmit(outs)
			if due {
				if err := n.announce(nil); err != nil {
					n.log.Debug("announce failed", "err", err)
				}
			}
			n.syncLoopTick(now)
			if n.rotateAddress(now) {
				go func() { _ = n.announce(nil) }()
			}
		}
	}
}

// ---------------------------------------------------------------------------
// transport handler

type handler struct{ n *Node }

func (h handler) LinkUp(t transport.Transport, id transport.LinkID, info transport.LinkInfo) {
	n := h.n
	k := linkKey{t, id}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	_, existed := n.links[k]
	n.links[k] = &link{key: k, info: info}
	n.mu.Unlock()
	if !existed {
		n.events.push(LinkChanged{Transport: t.Name(), Link: string(id), Up: true})
	}
	n.log.Debug("link up", "transport", t.Name(), "link", id, "refresh", existed)
	// Introduce ourselves to the new neighbour(s).
	go func() {
		time.Sleep(time.Duration(mrand.N(50)) * time.Millisecond)
		if err := n.announce(&k); err != nil {
			n.log.Debug("announce failed", "err", err)
		}
	}()
	n.scheduleLinkSync(k)
}

func (h handler) LinkDown(t transport.Transport, id transport.LinkID) {
	n := h.n
	k := linkKey{t, id}
	n.mu.Lock()
	_, existed := n.links[k]
	delete(n.links, k)
	delete(n.lastIntro, k)
	delete(n.lastSyncResp, k)
	for _, p := range n.peers {
		delete(p.heard, k)
		delete(p.proven, k)
		if p.direct != nil && *p.direct == k {
			p.direct = nil
			for other, at := range p.heard { // still a neighbour, another way
				if p.direct == nil || at.After(p.heard[*p.direct]) {
					p.direct = &other
				}
			}
		}
	}
	n.mu.Unlock()
	if existed {
		n.events.push(LinkChanged{Transport: t.Name(), Link: string(id), Up: false})
	}
}

func (h handler) Frame(t transport.Transport, id transport.LinkID, frame []byte) {
	h.n.receive(linkKey{t, id}, frame)
}
