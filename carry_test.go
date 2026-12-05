package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// TestCarriedDataSurvivesRestart: a mule picks up a courier envelope and a
// public message, is restarted (export, new node, import), then meets the
// recipient and a late joiner and hands both over.
func TestCarriedDataSurvivesRestart(t *testing.T) {
	net := memory.NewNetwork()
	opts := func(c *Config) {
		c.AnnounceInterval = time.Second
		c.PeerTimeout = 3 * time.Second
		c.SyncInterval = 500 * time.Millisecond
		c.Courier = c.Nickname == "M"
	}
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"A": net.Endpoint("A"), "M": net.Endpoint("M"), "B": net.Endpoint("B"),
	}, opts)
	a, m, b := nodes["A"], nodes["M"], nodes["B"]

	// A learns B's keys, then B leaves.
	net.Connect("A", "M")
	net.Connect("M", "B")
	waitPeer(t, a, b.ID())
	net.Disconnect("M", "B")
	waitFor(t, a, 10*time.Second, func(e PeerLeft) bool { return e.PeerID == b.ID() })
	waitFor(t, m, 10*time.Second, func(e PeerLeft) bool { return e.PeerID == b.ID() })

	id, err := a.SendPrivate(b.ID(), "carried across a restart")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SendPublic("public news"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, m, 5*time.Second, func(pm PublicMessage) bool { return pm.Text == "public news" })
	time.Sleep(300 * time.Millisecond)
	if n, _ := m.couriers.stats(); n != 1 {
		t.Fatalf("mule carries %d envelopes", n)
	}

	blob, err := m.ExportCarried()
	if err != nil {
		t.Fatal(err)
	}
	seed := m.Identity().Seed()
	net.Disconnect("A", "M")
	m.Close()

	// The mule restarts with the same identity and its carried data.
	mid, _ := identity.FromSeed(seed)
	cfg := Config{Identity: mid, Nickname: "M", Transports: []transport.Transport{net.Endpoint("M2")}, RelayJitter: 5 * time.Millisecond}
	opts(&cfg)
	cfg.Courier = true
	m2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.ImportCarried(blob); err != nil {
		t.Fatal(err)
	}
	if st := m2.Stats(); st.CourierEnvelopes != 1 || st.SyncItems < 2 {
		t.Fatalf("after import: %+v", st)
	}
	if err := m2.Start(); err != nil {
		t.Fatal(err)
	}
	defer m2.Close()

	// It meets B (and a late joiner C) far from A.
	cid, _ := identity.Generate()
	cn, _ := New(Config{Identity: cid, Nickname: "C", Transports: []transport.Transport{net.Endpoint("C")}, RelayJitter: 5 * time.Millisecond})
	c := &testNode{Node: cn, name: "C", evs: make(chan Event, 1000)}
	go func() {
		for ev := range cn.Events() {
			c.evs <- ev
		}
	}()
	cn.Start()
	defer cn.Close()
	net.Connect("M2", "B")
	net.Connect("M2", "C")

	pm := waitFor(t, b, 15*time.Second, func(pm PrivateMessage) bool { return pm.ID == id })
	if !pm.ViaCourier || pm.From != a.ID() {
		t.Fatalf("got %+v", pm)
	}
	pub := waitFor(t, c, 15*time.Second, func(pm PublicMessage) bool { return pm.Text == "public news" })
	if !pub.Verified || pub.From != a.ID() {
		t.Fatalf("synced public message: %+v", pub)
	}
	if err := m2.ImportCarried([]byte(`{"format":99}`)); err == nil {
		t.Fatal("unknown format accepted")
	}
}
