package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// lineWithTTL builds A - B - C - D where A originates with the given TTL.
func lineWithTTL(t *testing.T, ttl uint8) map[string]*testNode {
	t.Helper()
	net := memory.NewNetwork()
	ts := map[string]transport.Transport{}
	for _, name := range []string{"A", "B", "C", "D"} {
		ts[name] = net.Endpoint(name)
	}
	nodes := newTestNodesWith(t, ts, func(c *Config) {
		c.SyncInterval = 300 * time.Millisecond
		if c.Nickname == "A" {
			c.TTL = ttl
		}
	})
	net.Connect("A", "B")
	net.Connect("B", "C")
	net.Connect("C", "D")
	return nodes
}

// noMatch fails if an event matching pred arrives within d.
func noMatch[T Event](t *testing.T, tn *testNode, d time.Duration, pred func(T) bool) {
	t.Helper()
	for _, ev := range tn.backlog {
		if e, ok := ev.(T); ok && pred(e) {
			t.Fatalf("%s: unexpected %+v", tn.name, e)
		}
	}
	deadline := time.After(d)
	for {
		select {
		case ev := <-tn.evs:
			if e, ok := ev.(T); ok && pred(e) {
				t.Fatalf("%s: unexpected %+v", tn.name, e)
			}
			tn.backlog = append(tn.backlog, ev)
		case <-deadline:
			return
		}
	}
}

func TestTTLLimitsReach(t *testing.T) {
	nodes := lineWithTTL(t, 2)
	a := nodes["A"]
	if a.TTL() != 2 {
		t.Fatalf("TTL = %d", a.TTL())
	}
	waitPeer(t, nodes["C"], a.ID())
	if err := a.SendPublic("two hops"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"B", "C"} {
		waitFor(t, nodes[name], 5*time.Second, func(m PublicMessage) bool { return m.Text == "two hops" })
	}
	// D is three hops away: neither the flood nor gossip sync (several
	// rounds at this sync interval) may bring it there.
	noMatch(t, nodes["D"], 3*time.Second, func(m PublicMessage) bool { return m.Text == "two hops" })
}

// TestSyncRespectsHopBudget: sync carries a message to a node that was
// out of range, but only as far as the originator's TTL allows.
func TestSyncRespectsHopBudget(t *testing.T) {
	net := memory.NewNetwork()
	ts := map[string]transport.Transport{}
	for _, name := range []string{"A", "B", "C", "D", "E"} {
		ts[name] = net.Endpoint(name)
	}
	nodes := newTestNodesWith(t, ts, func(c *Config) {
		c.SyncInterval = 300 * time.Millisecond
		if c.Nickname == "A" {
			c.TTL = 3
		}
	})
	net.Connect("A", "B")
	net.Connect("B", "C")
	a := nodes["A"]
	waitPeer(t, nodes["C"], a.ID())
	if err := a.SendPublic("budget"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, nodes["C"], 5*time.Second, func(m PublicMessage) bool { return m.Text == "budget" })

	// D and E arrive later, out of range of the flood.
	net.Connect("C", "D")
	net.Connect("D", "E")
	m := waitFor(t, nodes["D"], 10*time.Second, func(m PublicMessage) bool { return m.Text == "budget" })
	if !m.Verified || m.From != a.ID() {
		t.Fatalf("synced message: %+v", m)
	}
	noMatch(t, nodes["E"], 3*time.Second, func(m PublicMessage) bool { return m.Text == "budget" })
}

func TestTTLDirectNeighbourDetection(t *testing.T) {
	for _, ttl := range []uint8{1, 3, 100} {
		nodes := lineWithTTL(t, ttl)
		a, b := nodes["A"], nodes["B"]
		waitPeer(t, b, a.ID())
		p, _ := b.Peer(a.ID())
		if !p.Direct {
			t.Fatalf("ttl %d: B should see A as a direct neighbour: %+v", ttl, p)
		}
		if ttl > 2 {
			waitPeer(t, nodes["C"], a.ID())
			if p, _ := nodes["C"].Peer(a.ID()); p.Direct {
				t.Fatalf("ttl %d: C must not see A as direct", ttl)
			}
		}
	}
}

func TestSetTTLAtRuntime(t *testing.T) {
	nodes := lineWithTTL(t, 1)
	a := nodes["A"]
	waitPeer(t, nodes["B"], a.ID())
	if err := a.SendPublic("one"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, nodes["B"], 5*time.Second, func(m PublicMessage) bool { return m.Text == "one" })
	noMatch(t, nodes["C"], 500*time.Millisecond, func(m PublicMessage) bool { return m.Text == "one" && m.From == a.ID() })

	if err := a.SetTTL(0); err == nil {
		t.Fatal("TTL 0 accepted")
	}
	if err := a.SetTTL(5); err != nil {
		t.Fatal(err)
	}
	waitPeer(t, nodes["D"], a.ID())
	if err := a.SendPublic("five"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, nodes["D"], 5*time.Second, func(m PublicMessage) bool { return m.Text == "five" })
	// B keeps A as direct after the TTL changed (the new announce says 5).
	time.Sleep(200 * time.Millisecond)
	if p, _ := nodes["B"].Peer(a.ID()); !p.Direct {
		t.Fatal("B lost A as direct neighbour after SetTTL")
	}
}

func TestPrivateMessageWithHighTTL(t *testing.T) {
	nodes := lineWithTTL(t, 100)
	a, d := nodes["A"], nodes["D"]
	waitPeer(t, a, d.ID())
	waitPeer(t, d, a.ID())
	id, err := a.SendPrivate(d.ID(), "far")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, d, 10*time.Second, func(m PrivateMessage) bool { return m.ID == id && m.Text == "far" })
	waitFor(t, a, 10*time.Second, func(e Delivered) bool { return e.MessageID == id })
}
