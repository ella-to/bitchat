// Store-and-forward: message a peer who is offline; a courier node keeps
// the sealed envelope and delivers it when they come back.
//
//	alice ── courier ── bob (goes away, comes back)
//
//	go run ./examples/13-offline-courier
package main

import (
	"fmt"
	"log"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

func main() {
	net := memory.NewNetwork()
	alice := newNode(net, "alice", false)
	courier := newNode(net, "courier", true) // Config.Courier = true
	bob := newNode(net, "bob", false)
	defer alice.Close()
	defer courier.Close()
	defer bob.Close()
	net.Connect("alice", "courier")
	net.Connect("courier", "bob")
	waitForPeer(alice, bob.ID())

	fmt.Println("bob walks out of range...")
	net.Disconnect("courier", "bob")
	for p, _ := alice.Peer(bob.ID()); p.Online; p, _ = alice.Peer(bob.ID()) {
		time.Sleep(100 * time.Millisecond)
	}

	alice.SendPrivate(bob.ID(), "the meeting moved to 3pm")
	time.Sleep(500 * time.Millisecond)
	fmt.Printf("courier holds %d sealed envelope(s) it cannot read\n", courier.Stats().CourierEnvelopes)

	fmt.Println("bob comes back...")
	net.Connect("courier", "bob")
	m := next[bitchat.PrivateMessage](bob)
	fmt.Printf("bob got %q (via courier: %v)\n", m.Text, m.ViaCourier)
}

func next[T bitchat.Event](n *bitchat.Node) T {
	timeout := time.After(20 * time.Second)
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

func newNode(net *memory.Network, name string, courier bool) *bitchat.Node {
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{
		Identity:         id,
		Nickname:         name,
		Transports:       []transport.Transport{net.Endpoint(name)},
		Courier:          courier,
		AnnounceInterval: time.Second, // fast presence for the demo
		PeerTimeout:      3 * time.Second,
	})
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
