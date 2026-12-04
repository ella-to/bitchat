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
