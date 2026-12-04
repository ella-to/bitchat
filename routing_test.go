package bitchat

import (
	"sync/atomic"
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// tap wraps a transport and counts received frames of one packet type.
type tap struct {
	transport.Transport
	typ   protocol.MessageType
	count atomic.Int64
}

func (t *tap) Start(h transport.Handler) error { return t.Transport.Start(&tapHandler{h, t}) }

type tapHandler struct {
	transport.Handler
	t *tap
}

func (h *tapHandler) Frame(tr transport.Transport, id transport.LinkID, f []byte) {
	if p, err := protocol.Decode(f); err == nil {
		typ := p.Type
		if typ == protocol.TypeFragment {
			if fr, err := protocol.DecodeFragment(p.Payload); err == nil {
				typ = fr.OriginalType
			}
		}
		if typ == h.t.typ {
			h.t.count.Add(1)
		}
	}
	h.Handler.Frame(tr, id, f)
}

func TestSourceRoutingAvoidsOffPathNodes(t *testing.T) {
	net := memory.NewNetwork()
	xTap := &tap{Transport: net.Endpoint("X"), typ: protocol.TypeNoiseEncrypted}
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"A": net.Endpoint("A"), "B": net.Endpoint("B"), "C": net.Endpoint("C"),
		"D": net.Endpoint("D"), "X": xTap,
	})
	net.Connect("A", "B")
	net.Connect("B", "C")
	net.Connect("C", "D")
	net.Connect("B", "X")
	a, d := nodes["A"], nodes["D"]

	// Wait until A knows a confirmed path to D (neighbour lists arrive with
	// the second announce round).
	deadline := time.Now().Add(15 * time.Second)
	for {
		a.mu.Lock()
		hops := a.pathLocked(d.ID())
		a.mu.Unlock()
		if len(hops) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no route A->D: %v", hops)
		}
		time.Sleep(50 * time.Millisecond)
	}

	if err := a.Connect(d.ID()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, a, 10*time.Second, func(e SessionEstablished) bool { return e.PeerID == d.ID() })
	before := xTap.count.Load()
	for range 5 {
		a.SendPrivate(d.ID(), "routed")
	}
	for range 5 {
		waitFor(t, d, 5*time.Second, func(m PrivateMessage) bool { return m.Text == "routed" })
	}
	for range 5 {
		waitFor(t, a, 5*time.Second, func(e Delivered) bool { return true })
	}
	time.Sleep(200 * time.Millisecond)
	if got := xTap.count.Load() - before; got != 0 {
		t.Fatalf("off-path node X received %d encrypted frames; routing should avoid it", got)
	}
}

func TestRoutedSendFallsBackToFlooding(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C")
	net.Connect("A", "B")
	net.Connect("B", "C")
	a, c := nodes["A"], nodes["C"]
	waitPeer(t, a, c.ID())
	if err := a.Connect(c.ID()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, a, 10*time.Second, func(e SessionEstablished) bool { return e.PeerID == c.ID() })

	// Poison A's topology with a route through a node that does not relay
	// (a bogus hop), so the routed send is lost and must be retried.
	a.mu.Lock()
	b := a.peers[nodes["B"].ID()]
	cp := a.peers[c.ID()]
	bogus := PeerID{9, 9, 9, 9, 9, 9, 9, 9}
	a.peers[bogus] = &peer{id: bogus, online: true, direct: b.direct, neighbors: []PeerID{a.me, c.ID()}, lastSeen: time.Now()}
	cp.neighbors = []PeerID{bogus}
	cp.online = true
	b.neighbors = nil // B no longer confirms the A-B-C path
	a.mu.Unlock()

	id, _ := a.SendPrivate(c.ID(), "eventually")
	m := waitFor(t, c, 20*time.Second, func(m PrivateMessage) bool { return m.Text == "eventually" })
	if m.ID != id {
		t.Fatal("wrong message")
	}
	waitFor(t, a, 20*time.Second, func(e Delivered) bool { return e.MessageID == id })
}
