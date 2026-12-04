package bitchat

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

type testNode struct {
	*Node
	name    string
	evs     chan Event
	backlog []Event
}

func newTestNodes(t *testing.T, net *memory.Network, names ...string) map[string]*testNode {
	t.Helper()
	ts := map[string]transport.Transport{}
	for _, name := range names {
		ts[name] = net.Endpoint(name)
	}
	return newTestNodesWith(t, ts)
}

func newTestNodesWith(t *testing.T, ts map[string]transport.Transport, opts ...func(*Config)) map[string]*testNode {
	t.Helper()
	out := map[string]*testNode{}
	for name, tr := range ts {
		id, err := identity.Generate()
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{
			Identity:         id,
			Nickname:         name,
			Transports:       []transport.Transport{tr},
			AnnounceInterval: 2 * time.Second,
			RelayJitter:      5 * time.Millisecond,
		}
		for _, o := range opts {
			o(&cfg)
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tn := &testNode{Node: n, name: name, evs: make(chan Event, 1000)}
		go func() {
			for ev := range n.Events() {
				tn.evs <- ev
			}
		}()
		out[name] = tn
	}
	for _, tn := range out {
		if err := tn.Start(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, tn := range out {
			tn.Close()
		}
	})
	return out
}

// waitFor waits until pred matches an event.
func waitFor[T Event](t *testing.T, tn *testNode, timeout time.Duration, pred func(T) bool) T {
	t.Helper()
	for i, ev := range tn.backlog {
		if e, ok := ev.(T); ok && (pred == nil || pred(e)) {
			tn.backlog = append(tn.backlog[:i:i], tn.backlog[i+1:]...)
			return e
		}
	}
	deadline := time.After(timeout)
	for {
		select {
		case ev := <-tn.evs:
			if e, ok := ev.(T); ok && (pred == nil || pred(e)) {
				return e
			}
			tn.backlog = append(tn.backlog, ev)
		case <-deadline:
			var zero T
			t.Fatalf("%s: timed out waiting for %T", tn.name, zero)
			return zero
		}
	}
}

func waitPeer(t *testing.T, tn *testNode, id PeerID) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if p, ok := tn.Peer(id); ok && p.Online {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s never discovered %s", tn.name, id)
}

// line builds A - B - C - D.
func line(t *testing.T) (*memory.Network, map[string]*testNode) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C", "D")
	net.Connect("A", "B")
	net.Connect("B", "C")
	net.Connect("C", "D")
	return net, nodes
}

func TestDiscoveryAcrossHops(t *testing.T) {
	_, nodes := line(t)
	waitPeer(t, nodes["A"], nodes["D"].ID())
	waitPeer(t, nodes["D"], nodes["A"].ID())

	pa, _ := nodes["B"].Peer(nodes["A"].ID())
	if !pa.Direct || pa.Nickname != "A" || pa.Fingerprint != nodes["A"].Fingerprint() {
		t.Fatalf("B's view of A wrong: %+v", pa)
	}
	pd, _ := nodes["A"].Peer(nodes["D"].ID())
	if pd.Direct {
		t.Fatal("D should not be a direct neighbour of A")
	}
}

func TestPublicMessageFlood(t *testing.T) {
	_, nodes := line(t)
	waitPeer(t, nodes["D"], nodes["A"].ID())
	if err := nodes["A"].SendPublic("hello mesh"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"B", "C", "D"} {
		m := waitFor(t, nodes[name], 5*time.Second, func(m PublicMessage) bool { return m.Text == "hello mesh" })
		if !m.Verified || m.Nickname != "A" || m.From != nodes["A"].ID() {
			t.Fatalf("%s got %+v", name, m)
		}
	}
	// No duplicates delivered.
	select {
	case ev := <-nodes["D"].evs:
		if m, ok := ev.(PublicMessage); ok && m.Text == "hello mesh" {
			t.Fatal("duplicate delivery")
		}
	case <-time.After(300 * time.Millisecond):
	}
}

func TestPrivateMessageThroughRelays(t *testing.T) {
	_, nodes := line(t)
	a, d := nodes["A"], nodes["D"]
	waitPeer(t, a, d.ID())

	id, err := a.SendPrivate(d.ID(), "secret for D")
	if err != nil {
		t.Fatal(err)
	}
	se := waitFor(t, a, 10*time.Second, func(e SessionEstablished) bool { return e.PeerID == d.ID() })
	if se.Fingerprint != d.Fingerprint() {
		t.Fatal("wrong fingerprint")
	}
	m := waitFor(t, d, 10*time.Second, func(m PrivateMessage) bool { return true })
	if m.Text != "secret for D" || m.ID != id || m.From != a.ID() {
		t.Fatalf("got %+v", m)
	}
	waitFor(t, a, 5*time.Second, func(e Delivered) bool { return e.MessageID == id })

	// Relays must not see plaintext.
	for _, relay := range []*testNode{nodes["B"], nodes["C"]} {
	drain:
		for {
			select {
			case ev := <-relay.evs:
				if _, ok := ev.(PrivateMessage); ok {
					t.Fatal("relay decrypted a private message")
				}
			default:
				break drain
			}
		}
	}

	// Reply direction, read receipt, and both sides agree on the hash.
	sd := waitFor(t, d, 5*time.Second, func(e SessionEstablished) bool { return e.PeerID == a.ID() })
	if !bytes.Equal(sd.HandshakeHash, se.HandshakeHash) {
		t.Fatal("handshake hash mismatch")
	}
	if _, err := d.SendPrivate(a.ID(), "reply"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, a, 5*time.Second, func(m PrivateMessage) bool { return m.Text == "reply" })
	if err := a.SendReadReceipt(d.ID(), id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, d, 5*time.Second, func(r ReadReceipt) bool { return r.MessageID == id })
}

func TestSimultaneousHandshake(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "X", "Y")
	net.Connect("X", "Y")
	x, y := nodes["X"], nodes["Y"]
	waitPeer(t, x, y.ID())
	waitPeer(t, y, x.ID())
	x.SendPrivate(y.ID(), "from x")
	y.SendPrivate(x.ID(), "from y")
	waitFor(t, y, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "from x" })
	waitFor(t, x, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "from y" })
}

func TestLargePrivateFileAndLossyLink(t *testing.T) {
	net := memory.NewNetwork()
	net.Jitter = 3 * time.Millisecond // reorders fragments
	nodes := newTestNodes(t, net, "A", "B", "C")
	net.Connect("A", "B")
	net.Connect("B", "C")
	a, c := nodes["A"], nodes["C"]
	waitPeer(t, a, c.ID())
	data := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	if _, err := a.SendPrivateFile(c.ID(), "blob.bin", "application/octet-stream", data); err != nil {
		t.Fatal(err)
	}
	f := waitFor(t, c, 20*time.Second, func(f FileReceived) bool { return true })
	if !f.Private || f.File.Name != "blob.bin" || !bytes.Equal(f.File.Content, data) {
		t.Fatalf("bad file: private=%v name=%q len=%d", f.Private, f.File.Name, len(f.File.Content))
	}
}

func TestMeshRing(t *testing.T) {
	// A ring of 8 with chords: lots of duplicate paths.
	net := memory.NewNetwork()
	var names []string
	for i := range 8 {
		names = append(names, fmt.Sprintf("n%d", i))
	}
	nodes := newTestNodes(t, net, names...)
	for i := range 8 {
		net.Connect(names[i], names[(i+1)%8])
	}
	net.Connect("n0", "n4")
	waitPeer(t, nodes["n2"], nodes["n6"].ID())
	nodes["n2"].SendPublic("ring")
	for _, nm := range names {
		if nm == "n2" {
			continue
		}
		waitFor(t, nodes[nm], 5*time.Second, func(m PublicMessage) bool { return m.Text == "ring" })
	}
	if _, err := nodes["n2"].SendPrivate(nodes["n6"].ID(), "across"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, nodes["n6"], 10*time.Second, func(m PrivateMessage) bool { return m.Text == "across" })
}

func TestLeaveAndTimeout(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	net.Connect("A", "B")
	waitPeer(t, nodes["A"], nodes["B"].ID())
	bID := nodes["B"].ID()
	nodes["B"].Close()
	l := waitFor(t, nodes["A"], 5*time.Second, func(e PeerLeft) bool { return e.PeerID == bID })
	if l.TimedOut {
		t.Fatal("expected signed leave, got timeout")
	}
}

func TestForgedPublicMessageRejected(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	net.Connect("A", "B")
	a, b := nodes["A"], nodes["B"]
	waitPeer(t, b, a.ID())

	// An attacker node (not running a Node) injects a message claiming to be
	// from A, signed with a different key.
	mallory, _ := identity.Generate()
	ep := net.Endpoint("M")
	ep.Start(nopHandler{})
	net.Connect("M", "B")
	pkt, _ := (&Node{me: a.ID(), id: mallory}).newPacket(0x02, nil, []byte("forged"), true)
	frame, _ := pkt.Marshal()
	time.Sleep(50 * time.Millisecond)
	ep.Send("B", frame)

	a.SendPublic("genuine")
	m := waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return true })
	if m.Text != "genuine" {
		t.Fatalf("forged message delivered: %+v", m)
	}
}

type nopHandler struct{}

func (nopHandler) LinkUp(transport.Transport, transport.LinkID, transport.LinkInfo) {}
func (nopHandler) LinkDown(transport.Transport, transport.LinkID)                   {}
func (nopHandler) Frame(transport.Transport, transport.LinkID, []byte)              {}
