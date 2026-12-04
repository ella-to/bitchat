// Package ble implements the bitchat-pq transport over Bluetooth Low Energy.
//
// Every node is simultaneously
//
//   - a GATT peripheral: it advertises ServiceUUID and exposes one
//     characteristic (write / write-without-response / notify), and
//   - a GATT central: it scans for ServiceUUID, connects, subscribes to the
//     characteristic's notifications and writes to it.
//
// Each connection becomes a mesh link. Frames are chunked to the link MTU
// (see chunk.go) and reassembled on the other side.
//
// The radio itself is abstracted by the small Driver interface, so the
// same Go code runs everywhere:
//
//	platform        driver                                  cgo
//	--------------  --------------------------------------  ---
//	Linux           BlueZ over D-Bus (tinygo.org/x/bluetooth)  no
//	Windows         WinRT (tinygo.org/x/bluetooth)             no
//	macOS, iOS      CoreBluetooth (Objective-C, this package)  yes
//	Android         Kotlin driver via gomobile (see mobile/)   no (Java/Kotlin)
//	anything else   provide your own Driver
package ble

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ella.to/bitchat/transport"
)

// Default GATT identifiers of the bitchat-pq mesh. They intentionally differ
// from classic bitchat's so the two incompatible meshes never connect.
const (
	ServiceUUID        = "D3628603-30E9-4132-8F64-3830342A19C5"
	CharacteristicUUID = "0C7D9DF2-3B4B-43A3-997B-5F628E5FD6D3"
)

// DriverConfig is handed to Driver.Start.
type DriverConfig struct {
	ServiceUUID        string
	CharacteristicUUID string
	LocalName          string // optional advertised name
	MaxCentralLinks    int    // max outgoing (central role) connections
	ServerMTU          int    // chunk size for shared server links that cannot report MTU
}

// DriverEvents is implemented by the transport and called by drivers.
// Methods may be called from any thread and must not be called after Stop
// returns.
type DriverEvents interface {
	// LinkUp reports a connected and subscribed neighbour. mtu is the
	// largest chunk the driver can write on the link in one operation.
	// shared marks a link that fans out to several neighbours (a GATT
	// server that notifies all subscribers at once). Calling LinkUp again
	// updates the MTU and tells the mesh that new neighbours may be present.
	LinkUp(link string, mtu int, shared bool)
	// LinkDown reports a lost neighbour.
	LinkDown(link string)
	// Data delivers one received chunk (one GATT write or notification).
	Data(link string, chunk []byte)
}

// Driver is a platform BLE radio. Implementations only move opaque chunks;
// they must preserve the order of chunks written to a link, may block in
// Write for flow control, and should return an error from Write when a
// link is gone.
type Driver interface {
	Start(cfg DriverConfig, events DriverEvents) error
	Write(link string, chunk []byte) error
	Stop() error
}

// Config configures the BLE transport.
type Config struct {
	// Driver overrides the platform driver (required on Android, where the
	// Kotlin driver is passed in through the mobile package).
	Driver             Driver
	ServiceUUID        string // default ServiceUUID
	CharacteristicUUID string // default CharacteristicUUID
	LocalName          string
	MaxCentralLinks    int // default 6
	ServerMTU          int // default 180
	QueueLen           int // frames queued per link (default 512)
}

// Transport is the BLE transport.
type Transport struct {
	cfg Config
	drv Driver

	mu     sync.Mutex
	h      transport.Handler
	links  map[string]*bleLink
	rx     map[string]*assembler
	closed bool
}

type bleLink struct {
	id     string
	mu     sync.Mutex
	mtu    int
	shared bool
	q      chan []byte
	done   chan struct{}
}

// New creates a BLE transport using cfg.Driver or the platform default.
func New(cfg Config) (*Transport, error) {
	if cfg.ServiceUUID == "" {
		cfg.ServiceUUID = ServiceUUID
	}
	if cfg.CharacteristicUUID == "" {
		cfg.CharacteristicUUID = CharacteristicUUID
	}
	if cfg.MaxCentralLinks <= 0 {
		cfg.MaxCentralLinks = 6
	}
	if cfg.ServerMTU < MinMTU {
		cfg.ServerMTU = 180
	}
	if cfg.QueueLen <= 0 {
		cfg.QueueLen = 512
	}
	drv := cfg.Driver
	if drv == nil {
		var err error
		if drv, err = newPlatformDriver(); err != nil {
			return nil, err
		}
	}
	return &Transport{cfg: cfg, drv: drv, links: map[string]*bleLink{}, rx: map[string]*assembler{}}, nil
}

// Name implements transport.Transport.
func (t *Transport) Name() string { return "ble" }

// Start implements transport.Transport.
func (t *Transport) Start(h transport.Handler) error {
	t.mu.Lock()
	if t.h != nil || t.closed {
		t.mu.Unlock()
		return errors.New("ble: already started")
	}
	t.h = h
	t.mu.Unlock()
	return t.drv.Start(DriverConfig{
		ServiceUUID:        strings.ToUpper(t.cfg.ServiceUUID),
		CharacteristicUUID: strings.ToUpper(t.cfg.CharacteristicUUID),
		LocalName:          t.cfg.LocalName,
		MaxCentralLinks:    t.cfg.MaxCentralLinks,
		ServerMTU:          t.cfg.ServerMTU,
	}, driverEvents{t})
}

// Send implements transport.Transport.
func (t *Transport) Send(id transport.LinkID, frame []byte) error {
	t.mu.Lock()
	l := t.links[string(id)]
	t.mu.Unlock()
	if l == nil {
		return transport.ErrUnknownLink
	}
	select {
	case l.q <- frame:
		return nil
	case <-l.done:
		return transport.ErrUnknownLink
	default:
		return fmt.Errorf("ble: link %s: %w", id, transport.ErrQueueFull)
	}
}

// Close implements transport.Transport.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	links := t.links
	t.links = map[string]*bleLink{}
	t.mu.Unlock()
	for _, l := range links {
		close(l.done)
	}
	return t.drv.Stop()
}

// writer drains a link's queue, chunking frames to the current MTU.
func (t *Transport) writer(l *bleLink) {
	for {
		select {
		case <-l.done:
			return
		case frame := <-l.q:
			l.mu.Lock()
			mtu := l.mtu
			l.mu.Unlock()
			for _, c := range splitFrame(frame, mtu) {
				if err := t.drv.Write(l.id, c); err != nil {
					break // drop the rest of this frame
				}
			}
		}
	}
}

type driverEvents struct{ t *Transport }

func (e driverEvents) LinkUp(link string, mtu int, shared bool) {
	t := e.t
	if mtu < MinMTU {
		mtu = MinMTU
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	l := t.links[link]
	if l == nil {
		l = &bleLink{id: link, q: make(chan []byte, t.cfg.QueueLen), done: make(chan struct{})}
		t.links[link] = l
		go t.writer(l)
	}
	l.mu.Lock()
	l.mtu, l.shared = mtu, shared
	l.mu.Unlock()
	h := t.h
	t.mu.Unlock()
	if h != nil {
		h.LinkUp(t, transport.LinkID(link), transport.LinkInfo{Shared: shared})
	}
}

func (e driverEvents) LinkDown(link string) {
	t := e.t
	t.mu.Lock()
	l := t.links[link]
	delete(t.links, link)
	delete(t.rx, link)
	h := t.h
	t.mu.Unlock()
	if l != nil {
		close(l.done)
		if h != nil {
			h.LinkDown(t, transport.LinkID(link))
		}
	}
}

func (e driverEvents) Data(link string, chunk []byte) {
	t := e.t
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	a := t.rx[link]
	if a == nil {
		a = newAssembler()
		t.rx[link] = a
	}
	h := t.h
	t.mu.Unlock()
	if frame := a.add(chunk, time.Now()); frame != nil && h != nil {
		h.Frame(t, transport.LinkID(link), frame)
	}
}
