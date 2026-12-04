// Write your own transport. This one runs the mesh over TCP connections
// (e.g. to bridge two BLE islands over the internet, or over Wi-Fi Direct).
// A transport only does three things:
//
//	LinkUp / LinkDown   report neighbours
//	Frame               deliver complete frames
//	Send                send a frame on a link
//
// Run:
//
//	go run ./examples/06-tcp-transport
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
)

// TCP is a transport.Transport. Each TCP connection is one link.
// Frames are length-prefixed: [u32 length][frame].
type TCP struct {
	listen string   // address to listen on ("" = none)
	dial   []string // addresses to connect to

	mu    sync.Mutex
	h     transport.Handler
	conns map[transport.LinkID]net.Conn
	ln    net.Listener
}

func NewTCP(listen string, dial ...string) *TCP {
	return &TCP{listen: listen, dial: dial, conns: map[transport.LinkID]net.Conn{}}
}

func (t *TCP) Name() string { return "tcp" }

func (t *TCP) Start(h transport.Handler) error {
	t.h = h
	if t.listen != "" {
		ln, err := net.Listen("tcp", t.listen)
		if err != nil {
			return err
		}
		t.ln = ln
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go t.serve(c)
			}
		}()
	}
	for _, addr := range t.dial {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			return err
		}
		go t.serve(c)
	}
	return nil
}

func (t *TCP) serve(c net.Conn) {
	id := transport.LinkID(c.LocalAddr().String() + "->" + c.RemoteAddr().String())
	t.mu.Lock()
	t.conns[id] = c
	t.mu.Unlock()
	t.h.LinkUp(t, id, transport.LinkInfo{})

	defer func() {
		t.mu.Lock()
		delete(t.conns, id)
		t.mu.Unlock()
		c.Close()
		t.h.LinkDown(t, id)
	}()
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		frame := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(c, frame); err != nil {
			return
		}
		t.h.Frame(t, id, frame)
	}
}

func (t *TCP) Send(id transport.LinkID, frame []byte) error {
	t.mu.Lock()
	c := t.conns[id]
	t.mu.Unlock()
	if c == nil {
		return transport.ErrUnknownLink
	}
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(frame)))
	_, err := c.Write(append(msg, frame...)) // TCP: one write keeps frames atomic per conn
	return err
}

func (t *TCP) Close() error {
	if t.ln != nil {
		t.ln.Close()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range t.conns {
		c.Close()
	}
	return nil
}

func main() {
	// hub listens, two spokes dial it:  spoke1 ── hub ── spoke2
	hub := newNode("hub", NewTCP("127.0.0.1:47001"))
	spoke1 := newNode("spoke1", NewTCP("", "127.0.0.1:47001"))
	spoke2 := newNode("spoke2", NewTCP("", "127.0.0.1:47001"))
	defer hub.Close()
	defer spoke1.Close()
	defer spoke2.Close()

	waitForPeer(spoke1, spoke2.ID())
	spoke1.SendPrivate(spoke2.ID(), "routed through the hub over TCP")

	for ev := range spoke2.Events() {
		if m, ok := ev.(bitchat.PrivateMessage); ok {
			fmt.Printf("spoke2 got %q from %s\n", m.Text, m.Nickname)
			return
		}
	}
}

func newNode(name string, t transport.Transport) *bitchat.Node {
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{Identity: id, Nickname: name, Transports: []transport.Transport{t}})
	if err != nil {
		log.Fatal(err)
	}
	if err := n.Start(); err != nil {
		log.Fatal(err)
	}
	return n
}

func waitForPeer(n *bitchat.Node, id bitchat.PeerID) {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p, ok := n.Peer(id); ok && p.Online {
			return
		}
	}
	log.Fatalf("peer %s not found", id)
}
