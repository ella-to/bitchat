package bitchat

import (
	"sync"
	"time"

	"ella.to/bitchat/protocol"
)

// Event is delivered on Node.Events. Use a type switch on the concrete
// types below.
type Event interface{ isEvent() }

// PeerJoined is emitted when a peer is first seen (or comes back after
// timing out). Peer identity is always verified (announces are signed).
type PeerJoined struct{ Peer PeerInfo }

// PeerUpdated is emitted when a known peer changes its nickname.
type PeerUpdated struct{ Peer PeerInfo }

// PeerLeft is emitted when a peer sends a signed leave or times out.
type PeerLeft struct {
	PeerID   PeerID
	Nickname string
	TimedOut bool
}

// PublicMessage is a broadcast chat message.
type PublicMessage struct {
	ID        string // the same on every node, whatever the wire encoding (content ID)
	From      PeerID
	Nickname  string
	Text      string
	Timestamp time.Time
	// Verified is true when the message carried a valid ML-DSA-65
	// signature from the sender's announced identity.
	Verified bool
}

// PrivateMessage is an end-to-end encrypted direct message.
type PrivateMessage struct {
	ID         string
	From       PeerID
	Nickname   string
	Text       string
	Timestamp  time.Time
	ViaCourier bool // delivered later by a store-and-forward courier
}

// Sent is emitted when a private message or file left this node (or the
// first of it), over the named transports: first soon after it was sent, and
// again when it goes other ways (Routes). One that has to wait, for a link or
// for a session, is silent until then.
type Sent struct {
	PeerID     PeerID
	MessageID  string
	Transports []string
}

// Delivered is emitted when a peer acknowledges a private message.
type Delivered struct {
	PeerID    PeerID
	MessageID string
}

// ReadReceipt is emitted when a peer marks a private message as read.
type ReadReceipt struct {
	PeerID    PeerID
	MessageID string
}

// FileReceived is a public (signed) or private (encrypted) file.
type FileReceived struct {
	From     PeerID
	Nickname string
	Private  bool
	Verified bool // public files: signature valid; private files: always true
	File     protocol.File
	// ViaCourier marks a private file delivered by a courier.
	ViaCourier bool
}

// TransferProgress tells how far a private file is, on both sides. The
// sender gets Delivered at the end, the receiver FileReceived; Done is then
// Size. A transfer whose peer goes away is silent until it is back.
type TransferProgress struct {
	PeerID   PeerID
	ID       string // the file's ID
	Name     string
	MIME     string
	Meta     []byte // protocol.File.Meta
	Incoming bool
	Done     int     // bytes that arrived
	Size     int     // bytes
	Rate     float64 // bytes per second (0: not known yet)
}

// QualityChanged is emitted when the way to a peer was measured, by Probe
// or by a file.
type QualityChanged struct {
	PeerID  PeerID
	Quality LinkQuality
}

// DataReceived carries opaque application bytes sent with Node.SendData.
type DataReceived struct {
	From PeerID
	Data []byte
}

// SessionEstablished is emitted when a post-quantum session with a peer is
// ready. Fingerprint is the peer's identity fingerprint; HandshakeHash can be
// compared out of band to rule out a man in the middle.
type SessionEstablished struct {
	PeerID        PeerID
	Fingerprint   string
	HandshakeHash []byte
}

// SendFailed is emitted when queued private payloads are dropped because no
// session could be established.
type SendFailed struct {
	PeerID    PeerID
	MessageID string
	Reason    string
}

// LinkChanged reports transport links appearing or disappearing.
type LinkChanged struct {
	Transport string
	Link      string
	Up        bool
}

// GroupJoined is emitted when this node creates or is invited to a group.
type GroupJoined struct{ Group GroupInfo }

// GroupUpdated is emitted when a group's roster or key changes.
type GroupUpdated struct{ Group GroupInfo }

// GroupRemoved is emitted when the creator removes this node from a group.
type GroupRemoved struct{ GroupID GroupID }

// GroupMessage is a message in a private group.
type GroupMessage struct {
	GroupID   GroupID
	ID        string
	From      PeerID
	Nickname  string
	Text      string
	Timestamp time.Time
	Verified  bool // carried a valid ML-DSA signature
}

// GroupFileReceived is a file sent to a private group.
type GroupFileReceived struct {
	GroupID   GroupID
	From      PeerID
	Nickname  string
	File      protocol.File
	Timestamp time.Time
	Verified  bool // carried a valid ML-DSA signature
}

// ChannelMessage is a public message in a joined channel.
type ChannelMessage struct {
	Channel   string // e.g. "general" or "geo:dr5ru"
	ID        string
	From      PeerID
	Nickname  string
	Text      string
	Timestamp time.Time
	Verified  bool
}

// ChannelFileReceived is a public file in a joined channel.
type ChannelFileReceived struct {
	Channel   string
	From      PeerID
	Nickname  string
	File      protocol.File
	Timestamp time.Time
	Verified  bool
}

// VoiceFrame carries encoded audio frames from one packet of a burst.
// Packets may arrive out of order; use Seq for a jitter buffer.
type VoiceFrame struct {
	BurstID  string
	From     PeerID
	Nickname string
	Seq      uint16
	Codec    uint8
	Frames   [][]byte
	Private  bool
}

// VoiceEnd marks the end of a burst. For public bursts, Verified means
// every packet arrived and the final packet's ML-DSA signature over the
// burst digest is valid; private bursts are authenticated by the session.
type VoiceEnd struct {
	BurstID  string
	From     PeerID
	Nickname string
	Private  bool
	Verified bool
	Packets  int
}

// ContactsChanged is emitted when the state saved by ExportContacts
// changed: an offline key was issued or received, a recognition secret
// arrived, an invite was accepted or used, a fingerprint was pinned. Save
// ExportContacts when you see it. A key that exists only in memory is lost
// if the app is killed, and offline messages sent under it then cannot be
// read.
type ContactsChanged struct{}

func (ContactsChanged) isEvent()     {}
func (VoiceFrame) isEvent()          {}
func (VoiceEnd) isEvent()            {}
func (ChannelMessage) isEvent()      {}
func (ChannelFileReceived) isEvent() {}
func (GroupJoined) isEvent()         {}
func (GroupUpdated) isEvent()        {}
func (GroupRemoved) isEvent()        {}
func (GroupMessage) isEvent()        {}
func (GroupFileReceived) isEvent()   {}
func (PeerJoined) isEvent()          {}
func (PeerUpdated) isEvent()         {}
func (PeerLeft) isEvent()            {}
func (PublicMessage) isEvent()       {}
func (PrivateMessage) isEvent()      {}
func (Sent) isEvent()                {}
func (Delivered) isEvent()           {}
func (ReadReceipt) isEvent()         {}
func (FileReceived) isEvent()        {}
func (DataReceived) isEvent()        {}
func (TransferProgress) isEvent()    {}
func (QualityChanged) isEvent()      {}
func (SessionEstablished) isEvent()  {}
func (SendFailed) isEvent()          {}
func (LinkChanged) isEvent()         {}

// eventQueue is an unbounded (but capped) FIFO feeding a channel, so the
// mesh never blocks on a slow consumer.
type eventQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	q      []Event
	closed bool
	ch     chan Event
	max    int
}

func newEventQueue(max int) *eventQueue {
	e := &eventQueue{ch: make(chan Event), max: max}
	e.cond = sync.NewCond(&e.mu)
	go e.run()
	return e
}

func (e *eventQueue) push(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if len(e.q) >= e.max {
		e.q = e.q[1:] // drop oldest
	}
	e.q = append(e.q, ev)
	e.cond.Signal()
}

func (e *eventQueue) run() {
	for {
		e.mu.Lock()
		for len(e.q) == 0 && !e.closed {
			e.cond.Wait()
		}
		if len(e.q) == 0 && e.closed {
			e.mu.Unlock()
			close(e.ch)
			return
		}
		ev := e.q[0]
		e.q = e.q[1:]
		e.mu.Unlock()
		e.ch <- ev
	}
}

func (e *eventQueue) close() {
	e.mu.Lock()
	e.closed = true
	e.cond.Broadcast()
	e.mu.Unlock()
}
