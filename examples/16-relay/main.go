// Host a public relay and connect two nodes through it, all in one
// process. In production run cmd/bitchat-relay (or the Docker image) and
// point clients at wss://your-host/ws.
//
//	go run ./examples/16-relay
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ws"
)

func main() {
	// 1. The relay: a node whose transport is a WebSocket server.
	server := ws.NewServer(ws.ServerConfig{MaxPerIP: 8})
	relay := newNode("relay", true, server)
	defer relay.Close()

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(ln, server)
	url := "ws://" + ln.Addr().String()
	fmt.Println("relay listening on", url)

	// 2. Two nodes anywhere on the internet dial it.
	alice := newNode("alice", false, ws.NewClient(url, ws.ClientConfig{}))
	bob := newNode("bob", false, ws.NewClient(url, ws.ClientConfig{}))
	defer alice.Close()
	defer bob.Close()

	waitForPeer(alice, bob.ID())
	alice.SendPrivate(bob.ID(), "end-to-end encrypted; the relay only sees ciphertext")
	m := next[bitchat.PrivateMessage](bob)
	fmt.Printf("bob got %q from %s\n", m.Text, m.Nickname)

	cur, _ := server.Conns()
	fmt.Printf("relay: %d clients, stats %+v\n", cur, relay.Stats())
}

func next[T bitchat.Event](n *bitchat.Node) T {
	timeout := time.After(10 * time.Second)
	for {
		select {
		case ev := <-n.Events():
			if e, ok := ev.(T); ok {
				return e
			}
		case <-timeout:
			var zero T
			log.Fatalf("timed out waiting for %T", zero)
		}
	}
}

func newNode(name string, courier bool, t transport.Transport) *bitchat.Node {
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{Identity: id, Nickname: name, Transports: []transport.Transport{t}, Courier: courier})
	if err != nil {
		log.Fatal(err)
	}
	n.Start()
	return n
}

func waitForPeer(n *bitchat.Node, id bitchat.PeerID) {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p, ok := n.Peer(id); ok && p.Online {
			return
		}
	}
	log.Fatalf("peer %s not found", id)
}
