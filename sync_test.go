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
