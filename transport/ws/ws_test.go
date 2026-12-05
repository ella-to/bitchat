package ws_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
	"ella.to/bitchat/transport/ws"
)

func node(t *testing.T, name string, ts ...transport.Transport) *bitchat.Node {
	t.Helper()
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{Identity: id, Nickname: name, Transports: ts, Courier: name == "relay"})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func waitEvent[T bitchat.Event](t *testing.T, n *bitchat.Node, pred func(T) bool) T {
	t.Helper()
	timeout := time.After(15 * time.Second)
	for {
		select {
		case ev := <-n.Events():
			if e, ok := ev.(T); ok && pred(e) {
				return e
			}
		case <-timeout:
			var zero T
			t.Fatalf("timed out waiting for %T", zero)
			return zero
		}
	}
}

func TestRelayBridgesTwoNodes(t *testing.T) {
	srv := ws.NewServer(ws.ServerConfig{})
	relay := node(t, "relay", srv)
	hs := httptest.NewServer(srv)
	defer hs.Close()
	url := "ws" + strings.TrimPrefix(hs.URL, "http")

	alice := node(t, "alice", ws.NewClient(url, ws.ClientConfig{}))
	bob := node(t, "bob", ws.NewClient(url, ws.ClientConfig{}))

	waitEvent(t, alice, func(e bitchat.PeerJoined) bool { return e.Peer.ID == bob.ID() })
	alice.SendPublic("hello via relay")
	waitEvent(t, bob, func(m bitchat.PublicMessage) bool { return m.Text == "hello via relay" })

	alice.SendPrivate(bob.ID(), "secret via relay")
	m := waitEvent(t, bob, func(m bitchat.PrivateMessage) bool { return true })
	if m.Text != "secret via relay" || m.From != alice.ID() {
		t.Fatalf("got %+v", m)
	}
	if cur, _ := srv.Conns(); cur != 2 {
		t.Fatalf("relay has %d connections", cur)
	}
	if relay.Stats().Links != 2 {
		t.Fatalf("relay stats: %+v", relay.Stats())
	}
}

func TestServerPerIPLimit(t *testing.T) {
	srv := ws.NewServer(ws.ServerConfig{MaxPerIP: 1})
	node(t, "relay", srv)
	hs := httptest.NewServer(srv)
	defer hs.Close()
	url := "ws" + strings.TrimPrefix(hs.URL, "http")

	c1 := ws.NewClient(url, ws.ClientConfig{})
	node(t, "a", c1)
	deadline := time.Now().Add(5 * time.Second)
	for !c1.Connected() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	// A second connection from the same IP is refused with 429.
	req, _ := http.NewRequest("GET", hs.URL, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", resp.StatusCode)
	}
}

func TestClientReconnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	serve := func(l net.Listener) (*ws.Server, *http.Server) {
		srv := ws.NewServer(ws.ServerConfig{})
		node(t, "relay", srv)
		hsrv := &http.Server{Handler: srv}
		go hsrv.Serve(l)
		return srv, hsrv
	}
	srv1, h1 := serve(ln)

	c := ws.NewClient("ws://"+addr, ws.ClientConfig{MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond})
	node(t, "a", c)
	waitConnected := func(want bool) {
		deadline := time.Now().Add(5 * time.Second)
		for c.Connected() != want {
			if time.Now().After(deadline) {
				t.Fatalf("connected=%v never reached", want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitConnected(true)

	// The relay goes down...
	srv1.Close()
	h1.Close()
	waitConnected(false)

	// ...and comes back on the same address.
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, h2 := serve(ln2)
	defer h2.Close()
	waitConnected(true)
}

func nodeCfg(t *testing.T, cfg bitchat.Config) *bitchat.Node {
	t.Helper()
	id, _ := identity.Generate()
	cfg.Identity = id
	n, err := bitchat.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

// TestTransparentRelaySpendsNoHops: through a transparent relay, clients
// with a hop limit of 1 still reach each other, see each other as direct
// neighbours, and one more hop reaches a node behind a client.
func TestTransparentRelaySpendsNoHops(t *testing.T) {
	srv := ws.NewServer(ws.ServerConfig{})
	nodeCfg(t, bitchat.Config{Nickname: "relay", Transports: []transport.Transport{srv}, Courier: true, Transparent: true})
	hs := httptest.NewServer(srv)
	defer hs.Close()
	url := "ws" + strings.TrimPrefix(hs.URL, "http")

	mem := memory.NewNetwork()
	alice := nodeCfg(t, bitchat.Config{Nickname: "alice", TTL: 1, Transports: []transport.Transport{ws.NewClient(url, ws.ClientConfig{})}})
	bob := nodeCfg(t, bitchat.Config{Nickname: "bob", TTL: 1, Transports: []transport.Transport{ws.NewClient(url, ws.ClientConfig{}), mem.Endpoint("bob")}})
	carol := nodeCfg(t, bitchat.Config{Nickname: "carol", Transports: []transport.Transport{mem.Endpoint("carol")}})
	mem.Connect("bob", "carol")

	waitEvent(t, alice, func(e bitchat.PeerJoined) bool { return e.Peer.ID == bob.ID() })
	if p, _ := alice.Peer(bob.ID()); !p.Direct {
		t.Fatalf("alice should see bob as direct through a transparent relay: %+v", p)
	}
	if err := alice.SendPublic("one hop via relay"); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, bob, func(m bitchat.PublicMessage) bool { return m.Text == "one hop via relay" && m.Verified })

	id, err := alice.SendPrivate(bob.ID(), "private one hop")
	if err != nil {
		t.Fatal(err)
	}
	waitEvent(t, bob, func(m bitchat.PrivateMessage) bool { return m.ID == id })
	waitEvent(t, alice, func(e bitchat.Delivered) bool { return e.MessageID == id })

	// Carol is one hop behind bob: alice needs a hop limit of 2.
	if err := alice.SetTTL(2); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if p, ok := alice.Peer(carol.ID()); ok && p.Online {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("alice never saw carol")
		}
		time.Sleep(50 * time.Millisecond)
	}
	id, err = alice.SendPrivate(carol.ID(), "two hops")
	if err != nil {
		t.Fatal(err)
	}
	waitEvent(t, carol, func(m bitchat.PrivateMessage) bool { return m.ID == id && m.From == alice.ID() })
}
