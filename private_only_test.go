package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// A PrivateOnly node in the middle passes on private and group messages,
// and nothing public: not live, not in pieces, not later from its store,
// and not from a saved one.
func TestPrivateOnly(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"A": net.Endpoint("A"), "B": net.Endpoint("B"), "C": net.Endpoint("C"), "D": net.Endpoint("D"),
	}, func(c *Config) {
		c.SyncInterval = 300 * time.Millisecond
		c.PrivateOnly = c.Nickname == "B"
	})
	a, b, c, d := nodes["A"], nodes["B"], nodes["C"], nodes["D"]
	net.Connect("A", "B")
	net.Connect("B", "C")
	waitPeer(t, a, c.ID())
	waitPeer(t, c, a.ID())
	for _, n := range []*testNode{b, c, d} {
		if err := n.JoinChannel("news"); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.SendChannel("news", "a post"); err != nil {
		t.Fatal(err)
	}
	if err := a.SendPublic("to everyone"); err != nil {
		t.Fatal(err)
	}
	if err := a.SendChannelFileOf("news", protocol.File{ID: "f", Name: "a.jpg", Content: make([]byte, 100_000)}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SendPrivate(c.ID(), "for you only"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, c, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "for you only" })
	time.Sleep(time.Second) // a few rounds of gossip sync
	for _, n := range []*testNode{b, c} {
		noEvent[ChannelMessage](t, n, 100*time.Millisecond)
		noEvent[PublicMessage](t, n, 100*time.Millisecond)
		noEvent[ChannelFileReceived](t, n, 100*time.Millisecond)
	}

	// What A kept of it is not taken from a saved store either; a node
	// that allows public posts takes it.
	saved, err := a.ExportCarried()
	if err != nil {
		t.Fatal(err)
	}
	public := func(n *testNode) (found int) {
		n.syncs.mu.Lock()
		defer n.syncs.mu.Unlock()
		for _, it := range n.syncs.items {
			if it.typ == protocol.TypeMessage || it.typ == protocol.TypeChannelMessage || it.typ == protocol.TypeChannelFile {
				found++
			}
		}
		return found
	}
	for _, n := range []*testNode{b, d} {
		if err := n.ImportCarried(saved); err != nil {
			t.Fatal(err)
		}
	}
	if got := public(b); got != 0 {
		t.Errorf("a private node keeps %d public items", got)
	}
	if got := public(d); got != 3 {
		t.Errorf("another node took %d public items, want 3", got)
	}
}
