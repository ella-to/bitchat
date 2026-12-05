// Package transport defines the link-layer abstraction the mesh runs on.
//
// A Transport moves complete bitchat-pq frames between this node and its
// direct neighbours over "links". The mesh layer does everything else
// (routing, relaying, deduplication, fragmentation, encryption), so a
// transport only has to:
//
//   - report links coming up and going down,
//   - deliver every complete frame received on a link, and
//   - send a frame on a link.
//
// Implementations: transport/ble (Bluetooth LE on every platform),
// transport/udp (LAN multicast) and transport/memory (in-process, for tests
// and simulation).
package transport

import "errors"

// LinkID identifies a link within one transport. It is opaque to the mesh.
type LinkID string

// LinkInfo describes a link.
type LinkInfo struct {
	// Shared marks a multi-access link that may reach several neighbours
	// at once (e.g. a BLE GATT server whose notifications go to every
	// subscribed central, or a LAN multicast group). The mesh relays
	// packets back onto a shared link even if they arrived on it.
	Shared bool
	// Hub marks a link to a relay hub that forwards to many peers (e.g. an
	// internet relay). The mesh does not answer each newly seen peer behind
	// a hub with its own announce (gossip sync covers newcomers), which
	// would otherwise storm every client of the hub.
	Hub bool
}

// Handler receives link events from a transport. Calls may come from any
// goroutine; implementations must be safe for concurrent use and must not
// block for long.
type Handler interface {
	// LinkUp reports a new link. Calling it again for an existing link
	// signals "new neighbours may be present" (the mesh re-announces).
	LinkUp(t Transport, id LinkID, info LinkInfo)
	// LinkDown reports a lost link.
	LinkDown(t Transport, id LinkID)
	// Frame delivers one complete frame received on a link. The handler
	// takes ownership of frame.
	Frame(t Transport, id LinkID, frame []byte)
}

// Transport is a link layer.
type Transport interface {
	// Name is a short human-readable name ("ble", "udp", ...).
	Name() string
	// Start begins operation, reporting events to h.
	Start(h Handler) error
	// Send queues frame for transmission on link id. It must not block for
	// long; transports buffer internally and may drop under pressure.
	Send(id LinkID, frame []byte) error
	// Close stops the transport and releases its resources.
	Close() error
}

// Common errors.
var (
	ErrUnknownLink = errors.New("transport: unknown link")
	ErrClosed      = errors.New("transport: closed")
	ErrUnsupported = errors.New("transport: not supported on this platform")
	ErrQueueFull   = errors.New("transport: send queue full")
)
