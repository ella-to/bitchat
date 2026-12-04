package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

func TestPrivacyModeRotatingAddresses(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"A": net.Endpoint("A"), "B": net.Endpoint("B"), "O": net.Endpoint("O"),
	}, func(c *Config) {
		if c.Nickname == "A" {
			c.Privacy = true
			c.PrivacyEpoch = 2 * time.Second
		}
	})
	a, b, o := nodes["A"], nodes["B"], nodes["O"]
	net.Connect("A", "B")
	net.Connect("A", "O") // O is a stranger watching A

	if a.Address() == a.ID() {
		t.Fatal("privacy node uses its identity as address")
	}
	waitPeer(t, a, b.ID())

	// A befriends B: the session delivers A's recognition secret.
	if err := a.Connect(b.ID()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e SessionEstablished) bool { return e.PeerID == a.ID() })
	waitUntil(t, 5*time.Second, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		c := b.contacts[a.ID()]
		return c != nil && c.in != nil
	})

	// Survive two address rotations.
	seen := map[PeerID]bool{a.Address(): true}
	for len(seen) < 3 {
		waitUntil(t, 5*time.Second, func() bool { return !seen[a.Address()] })
		seen[a.Address()] = true
	}
	cur := a.Address()
	waitUntil(t, 5*time.Second, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		p := b.peers[a.ID()]
		return p != nil && p.online && p.addr == cur
	})

	if _, err := b.SendPrivate(a.ID(), "after rotation"); err != nil {
		t.Fatal(err)
	}
	m := waitFor(t, a, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "after rotation" })
	if m.From != b.ID() {
		t.Fatalf("A got message from %s", m.From)
	}
	a.SendPrivate(b.ID(), "hello from A")
	m = waitFor(t, b, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "hello from A" })
	if m.From != a.ID() {
		t.Fatalf("B attributes A's message to %s", m.From)
	}

	// Public messages: B (contact) attributes them to A; O sees an anonymous address.
	a.SendPublic("public from A")
	pb := waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return m.Text == "public from A" })
	if pb.From != a.ID() || pb.Verified {
		t.Fatalf("B view: %+v (privacy messages are unsigned)", pb)
	}
	po := waitFor(t, o, 5*time.Second, func(m PublicMessage) bool { return m.Text == "public from A" })
	if po.From == a.ID() {
		t.Fatal("stranger learned A's identity from a public message")
	}

	// The stranger never learns A's identity or fingerprint.
	if _, ok := o.Peer(a.ID()); ok {
		t.Fatal("stranger knows A's identity")
	}
	for _, p := range o.Peers() {
		if p.Fingerprint == a.Fingerprint() {
			t.Fatal("stranger learned A's fingerprint")
		}
	}
	anon := 0
	o.mu.Lock()
	for addr := range seen {
		if _, ok := o.peers[addr]; ok {
			anon++
		}
	}
	o.mu.Unlock()
	t.Logf("A used addresses %d, stranger currently tracks %d of them as separate anonymous peers", len(seen), anon)

	// Contacts persist across restarts.
	blob, err := b.ExportContacts()
	if err != nil || len(blob) == 0 {
		t.Fatal("export failed")
	}
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
