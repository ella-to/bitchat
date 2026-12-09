package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

func TestGossipSyncCatchesUpLateJoiner(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C")
	a, b, c := nodes["A"], nodes["B"], nodes["C"]
	net.Connect("A", "B")
	waitPeer(t, b, a.ID())

	texts := []string{"one", "two", "three"}
	for _, txt := range texts {
		a.SendPublic(txt)
		waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return m.Text == txt })
	}

	// C joins later; the messages were flooded before it existed.
	net.Connect("B", "C")
	got := map[string]int{}
	deadline := time.After(10 * time.Second)
	for len(got) < len(texts) {
		select {
		case ev := <-c.evs:
			if m, ok := ev.(PublicMessage); ok {
				got[m.Text]++
				if !m.Verified || m.From != a.ID() {
					t.Fatalf("synced message not verified: %+v", m)
				}
			}
		case <-deadline:
			t.Fatalf("late joiner only got %v", got)
		}
	}
	// A second sync round must not redeliver.
	time.Sleep(3 * time.Second)
	for {
		select {
		case ev := <-c.evs:
			if m, ok := ev.(PublicMessage); ok {
				t.Fatalf("message %q delivered twice", m.Text)
			}
		default:
			return
		}
	}
}

func TestSyncDisabled(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B"), "C": net.Endpoint("C")},
		func(c *Config) { c.SyncInterval = -1 })
	a, b, c := nodes["A"], nodes["B"], nodes["C"]
	net.Connect("A", "B")
	waitPeer(t, b, a.ID())
	a.SendPublic("before")
	waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return true })
	net.Connect("B", "C")
	time.Sleep(4 * time.Second)
	for {
		select {
		case ev := <-c.evs:
			if _, ok := ev.(PublicMessage); ok {
				t.Fatal("message synced although sync is disabled")
			}
		default:
			return
		}
	}
}

// SyncNow catches a late joiner up at once, before the first sync round
// (which waits 1.5 s after a link comes up).
func TestSyncNow(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B"), "C": net.Endpoint("C")},
		func(c *Config) { c.SyncInterval = time.Hour })
	a, b, c := nodes["A"], nodes["B"], nodes["C"]
	if r := c.SyncNow(); r.Links != 0 {
		t.Fatalf("no links yet, SyncNow reached %d", r.Links)
	}
	net.Connect("A", "B")
	waitPeer(t, b, a.ID())
	a.SendPublic("sent before C came")
	waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return true })

	net.Connect("B", "C")
	waitPeer(t, c, b.ID())
	start := time.Now()
	if r := c.SyncNow(); r.Links != 1 {
		t.Fatalf("SyncNow reached %d links, want 1", r.Links)
	}
	waitFor(t, c, 5*time.Second, func(m PublicMessage) bool { return m.Text == "sent before C came" })
	if d := time.Since(start); d > time.Second {
		t.Fatalf("caught up after %v: SyncNow did not sync at once", d)
	}
}
