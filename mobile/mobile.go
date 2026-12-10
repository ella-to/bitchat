// Package mobile is the gomobile-friendly facade over bitchat for Android
// (Kotlin/Java) and iOS (Swift/Objective-C).
//
// Build:
//
//	gomobile bind -target=android -androidapi 26 -o bitchat.aar ella.to/bitchat/mobile
//	gomobile bind -target=ios,iossimulator,macos -o Bitchat.xcframework ella.to/bitchat/mobile
//
// Only gomobile-supported types (string, []byte, bool, int, int64, and
// interfaces) cross the boundary.
//
// Radios:
//   - iOS / macOS: call UseNativeBLE() — CoreBluetooth is driven from the
//     Objective-C driver compiled into the framework.
//   - Android: implement Driver in Kotlin (see platform/android) and call
//     UseDriver(driver).
//   - Any platform: UseLAN() adds the UDP multicast transport and
//     UseRelay(url) connects to an internet relay (cmd/bitchat-relay).
package mobile

import (
	"encoding/json"
	"errors"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
	"ella.to/bitchat/transport/udp"
	"ella.to/bitchat/transport/ws"
)

// ServiceUUID and CharacteristicUUID are the GATT identifiers native
// drivers must use.
const (
	ServiceUUID        = ble.ServiceUUID
	CharacteristicUUID = ble.CharacteristicUUID
)

// Driver is a BLE radio implemented natively (e.g. Kotlin on Android).
//
// Contract:
//   - advertise ServiceUUID and host a GATT service with one characteristic
//     CharacteristicUUID (read, write, write-without-response, notify);
//   - scan for ServiceUUID, connect (up to maxCentralLinks), request a large
//     MTU, subscribe to notifications;
//   - report each subscribed connection with events.LinkUp(linkID, mtu,
//     false), where mtu is the max bytes per write/notification (ATT MTU-3);
//   - pass every received write/notification value to events.Data;
//   - Write(linkID, chunk) must send chunk as ONE write/notification,
//     preserving order per link (queue internally, block or throw when full).
type Driver interface {
	Start(serviceUUID, characteristicUUID string, maxCentralLinks int, events DriverEvents) error
	Write(link string, chunk []byte) error
	Stop() error
}

// DriverEvents is implemented in Go and handed to Driver.Start.
type DriverEvents interface {
	LinkUp(link string, mtu int, shared bool)
	LinkDown(link string)
	Data(link string, chunk []byte)
}

// Listener receives node events (implemented natively). Callbacks arrive on
// a background thread, in order.
type Listener interface {
	OnPeerJoined(peerID, nickname, fingerprint string)
	OnPeerLeft(peerID, nickname string)
	OnPublicMessage(messageID, peerID, nickname, text string, timestampMs int64, verified bool)
	OnPrivateMessage(messageID, peerID, nickname, text string, timestampMs int64)
	OnDelivered(peerID, messageID string)
	OnReadReceipt(peerID, messageID string)
	OnSessionEstablished(peerID, fingerprint string)
	OnFile(peerID, nickname, fileID, name, mime string, data []byte, isPrivate bool)
	OnData(peerID string, data []byte)
	OnSendFailed(peerID, messageID, reason string)
	OnLink(transport, link string, up bool)
	OnChannelMessage(channel, messageID, peerID, nickname, text string, timestampMs int64, verified bool)
	OnGroupMessage(groupID, messageID, peerID, nickname, text string, timestampMs int64, verified bool)
	// OnGroupEvent reports kind "joined", "updated" or "removed".
	OnGroupEvent(groupID, kind, name string)
	// OnVoiceFrame delivers one encoded audio frame; seq orders packets and
	// index orders frames within a packet.
	OnVoiceFrame(burstID, peerID, nickname string, seq, index, codec int, frame []byte, isPrivate bool)
	OnVoiceEnd(burstID, peerID string, verified, isPrivate bool)
}

// Options configures NewNodeWithOptions.
type Options struct {
	Nickname string
	// Privacy enables rotating addresses and identity-free presence. Such
	// a node only talks to contacts; pair new ones with invites.
	Privacy bool
	// PrivacyAnswerStrangers lets anyone open a session with a privacy-mode
	// node, which reveals its identity to whoever asks. Off by default.
	PrivacyAnswerStrangers bool
	// Courier stores messages for offline peers (always-on devices).
	Courier bool
	// RequireOfflineForwardSecrecy never falls back to sealing an offline
	// message to the recipient's long-term key (see bitchat.Config).
	RequireOfflineForwardSecrecy bool
	// DisableMessageSigning saves 3.3 KB per public message.
	DisableMessageSigning bool
	// RejectUnsigned drops public, channel and group messages that do not
	// carry a valid signature (anyone can forge those under any name).
	RejectUnsigned bool
	// AnnounceIntervalSeconds (0 = default 30).
	AnnounceIntervalSeconds int
}

// StateListener is told when state the app must persist changed. It is
// separate from Listener so existing Listener implementations keep
// compiling; register it with Node.SetStateListener before Start.
type StateListener interface {
	// OnContactsChanged: save ExportContacts now (see the Go docs of
	// bitchat.ContactsChanged).
	OnContactsChanged()
}

// NewIdentitySeed returns a fresh 32-byte identity seed. Store it in the
// Keychain / Android Keystore-protected storage.
func NewIdentitySeed() ([]byte, error) {
	id, err := identity.Generate()
	if err != nil {
		return nil, err
	}
	return id.Seed(), nil
}

// Node is a mesh node.
type Node struct {
	n     *bitchat.Node
	state StateListener
}

// SetStateListener registers a listener for "save your state" hints. Call
// it before Start.
func (m *Node) SetStateListener(l StateListener) { m.state = l }

// NewNode creates a node from a 32-byte identity seed.
func NewNode(seed []byte, nickname string) (*Node, error) {
	return NewNodeWithOptions(seed, &Options{Nickname: nickname})
}

// NewNodeWithOptions creates a node with options.
func NewNodeWithOptions(seed []byte, o *Options) (*Node, error) {
	if o == nil {
		o = &Options{}
	}
	id, err := identity.FromSeed(seed)
	if err != nil {
		return nil, err
	}
	n, err := bitchat.New(bitchat.Config{
		Identity:                     id,
		Nickname:                     o.Nickname,
		Privacy:                      o.Privacy,
		PrivacyAnswerStrangers:       o.PrivacyAnswerStrangers,
		Courier:                      o.Courier,
		DisableMessageSigning:        o.DisableMessageSigning,
		RequireOfflineForwardSecrecy: o.RequireOfflineForwardSecrecy,
		RejectUnsigned:               o.RejectUnsigned,
		AnnounceInterval:             time.Duration(o.AnnounceIntervalSeconds) * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return &Node{n: n}, nil
}

// UseNativeBLE adds the built-in BLE driver (iOS, macOS, Linux, Windows).
func (m *Node) UseNativeBLE() error {
	t, err := ble.New(ble.Config{LocalName: ""})
	if err != nil {
		if errors.Is(err, transport.ErrUnsupported) {
			return errors.New("bitchat: no built-in BLE driver on this platform; use UseDriver")
		}
		return err
	}
	return m.n.AddTransport(t)
}

// UseDriver adds a BLE transport backed by a native driver.
func (m *Node) UseDriver(d Driver) error {
	if d == nil {
		return errors.New("bitchat: nil driver")
	}
	t, err := ble.New(ble.Config{Driver: nativeDriver{d}})
	if err != nil {
		return err
	}
	return m.n.AddTransport(t)
}

// UseLAN adds the UDP multicast LAN transport (group "" = default).
func (m *Node) UseLAN(group string) error {
	t, err := udp.New(udp.Config{Group: group})
	if err != nil {
		return err
	}
	return m.n.AddTransport(t)
}

// UseRelay connects to an internet relay (ws:// or wss:// URL); it
// reconnects automatically. Can be called more than once.
func (m *Node) UseRelay(url string) error {
	return m.n.AddTransport(ws.NewClient(url, ws.ClientConfig{}))
}

// Start starts the node and begins delivering events to l.
func (m *Node) Start(l Listener) error {
	if l == nil {
		return errors.New("bitchat: nil listener")
	}
	if err := m.n.Start(); err != nil {
		return err
	}
	go dispatch(m.n.Events(), l, m.state)
	return nil
}

// Stop sends a signed leave and shuts the node down.
func (m *Node) Stop() error { return m.n.Close() }

// Address returns the current wire address (differs from PeerID in
// privacy mode).
func (m *Node) Address() string { return m.n.Address().String() }

// PeerID returns this node's peer ID (hex).
func (m *Node) PeerID() string { return m.n.ID().String() }

// Fingerprint returns this node's identity fingerprint (hex SHA-256).
func (m *Node) Fingerprint() string { return m.n.Fingerprint() }

// SetNickname changes the nickname.
func (m *Node) SetNickname(nick string) error { return m.n.SetNickname(nick) }

// SendPublic broadcasts a message.
func (m *Node) SendPublic(text string) error { return m.n.SendPublic(text) }

// SendPrivate sends an end-to-end encrypted message and returns its ID.
func (m *Node) SendPrivate(peerID, text string) (string, error) {
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return "", err
	}
	return m.n.SendPrivate(id, text)
}

// ResendPrivate sends a private message again under the ID SendPrivate
// returned. Use it when no OnDelivered came: the receiver shows the message
// once and acknowledges again.
func (m *Node) ResendPrivate(peerID, messageID, text string) error {
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return err
	}
	_, err = m.n.SendPrivateID(id, messageID, text)
	return err
}

// SendReadReceipt marks a received private message as read.
func (m *Node) SendReadReceipt(peerID, messageID string) error {
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return err
	}
	return m.n.SendReadReceipt(id, messageID)
}

// SendPublicFile broadcasts a file and returns its ID.
func (m *Node) SendPublicFile(name, mime string, data []byte) (string, error) {
	return m.n.SendPublicFile(name, mime, data)
}

// SendPrivateFile sends an encrypted file and returns its ID.
func (m *Node) SendPrivateFile(peerID, name, mime string, data []byte) (string, error) {
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return "", err
	}
	return m.n.SendPrivateFile(id, name, mime, data)
}

// SendData sends opaque encrypted application bytes.
func (m *Node) SendData(peerID string, data []byte) error {
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return err
	}
	return m.n.SendData(id, data)
}

// Connect proactively establishes a session with a peer.
func (m *Node) Connect(peerID string) error {
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return err
	}
	return m.n.Connect(id)
}

type peerJSON struct {
	ID          string `json:"id"`
	Nickname    string `json:"nickname"`
	Fingerprint string `json:"fingerprint"`
	Online      bool   `json:"online"`
	Direct      bool   `json:"direct"`
	HasSession  bool   `json:"hasSession"`
	LastSeenMs  int64  `json:"lastSeenMs"`
}

// PeersJSON returns all known peers as a JSON array.
func (m *Node) PeersJSON() string {
	var out []peerJSON
	for _, p := range m.n.Peers() {
		out = append(out, peerJSON{
			ID: p.ID.String(), Nickname: p.Nickname, Fingerprint: p.Fingerprint,
			Online: p.Online, Direct: p.Direct, HasSession: p.HasSession,
			LastSeenMs: p.LastSeen.UnixMilli(),
		})
	}
	b, _ := json.Marshal(out)
	if out == nil {
		return "[]"
	}
	return string(b)
}

func dispatch(evs <-chan bitchat.Event, l Listener, state StateListener) {
	ms := func(t time.Time) int64 { return t.UnixMilli() }
	for ev := range evs {
		switch e := ev.(type) {
		case bitchat.PeerJoined:
			l.OnPeerJoined(e.Peer.ID.String(), e.Peer.Nickname, e.Peer.Fingerprint)
		case bitchat.PeerUpdated:
			l.OnPeerJoined(e.Peer.ID.String(), e.Peer.Nickname, e.Peer.Fingerprint)
		case bitchat.PeerLeft:
			l.OnPeerLeft(e.PeerID.String(), e.Nickname)
		case bitchat.PublicMessage:
			l.OnPublicMessage(e.ID, e.From.String(), e.Nickname, e.Text, ms(e.Timestamp), e.Verified)
		case bitchat.PrivateMessage:
			l.OnPrivateMessage(e.ID, e.From.String(), e.Nickname, e.Text, ms(e.Timestamp))
		case bitchat.Delivered:
			l.OnDelivered(e.PeerID.String(), e.MessageID)
		case bitchat.ReadReceipt:
			l.OnReadReceipt(e.PeerID.String(), e.MessageID)
		case bitchat.SessionEstablished:
			l.OnSessionEstablished(e.PeerID.String(), e.Fingerprint)
		case bitchat.FileReceived:
			l.OnFile(e.From.String(), e.Nickname, e.File.ID, e.File.Name, e.File.MIME, e.File.Content, e.Private)
		case bitchat.DataReceived:
			l.OnData(e.From.String(), e.Data)
		case bitchat.SendFailed:
			l.OnSendFailed(e.PeerID.String(), e.MessageID, e.Reason)
		case bitchat.ContactsChanged:
			if state != nil {
				state.OnContactsChanged()
			}
		case bitchat.LinkChanged:
			l.OnLink(e.Transport, e.Link, e.Up)
		case bitchat.ChannelMessage:
			l.OnChannelMessage(e.Channel, e.ID, e.From.String(), e.Nickname, e.Text, ms(e.Timestamp), e.Verified)
		case bitchat.GroupMessage:
			l.OnGroupMessage(e.GroupID.String(), e.ID, e.From.String(), e.Nickname, e.Text, ms(e.Timestamp), e.Verified)
		case bitchat.GroupJoined:
			l.OnGroupEvent(e.Group.ID.String(), "joined", e.Group.Name)
		case bitchat.GroupUpdated:
			l.OnGroupEvent(e.Group.ID.String(), "updated", e.Group.Name)
		case bitchat.GroupRemoved:
			l.OnGroupEvent(e.GroupID.String(), "removed", "")
		case bitchat.VoiceFrame:
			for i, f := range e.Frames {
				l.OnVoiceFrame(e.BurstID, e.From.String(), e.Nickname, int(e.Seq), i, int(e.Codec), f, e.Private)
			}
		case bitchat.VoiceEnd:
			l.OnVoiceEnd(e.BurstID, e.From.String(), e.Verified, e.Private)
		}
	}
}

// nativeDriver adapts a gomobile Driver to ble.Driver.
type nativeDriver struct{ d Driver }

func (n nativeDriver) Start(cfg ble.DriverConfig, ev ble.DriverEvents) error {
	return n.d.Start(cfg.ServiceUUID, cfg.CharacteristicUUID, cfg.MaxCentralLinks, &eventsBridge{ev})
}
func (n nativeDriver) Write(link string, chunk []byte) error { return n.d.Write(link, chunk) }
func (n nativeDriver) Stop() error                           { return n.d.Stop() }

// eventsBridge is the Go object native drivers call back into.
type eventsBridge struct{ ev ble.DriverEvents }

func (b *eventsBridge) LinkUp(link string, mtu int, shared bool) { b.ev.LinkUp(link, mtu, shared) }
func (b *eventsBridge) LinkDown(link string)                     { b.ev.LinkDown(link) }
func (b *eventsBridge) Data(link string, chunk []byte) {
	b.ev.Data(link, append([]byte(nil), chunk...))
}
