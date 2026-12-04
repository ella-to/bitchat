// Three nodes in a line. alice and carol are not neighbours, bob relays.
//
//	alice ── bob ── carol
//
//	go run ./examples/01-hello-mesh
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

	alice := newNode(net, "alice")
	bob := newNode(net, "bob")
	carol := newNode(net, "carol")
	defer alice.Close()
	defer bob.Close()
	defer carol.Close()

	net.Connect("alice", "bob")
	net.Connect("bob", "carol")

	waitForPeer(alice, carol.ID())
	fmt.Println("alice can see carol through bob")

	alice.SendPublic("hello mesh 👋")

	for ev := range carol.Events() {
		if m, ok := ev.(bitchat.PublicMessage); ok {
			fmt.Printf("carol got %q from %s (signature verified: %v)\n", m.Text, m.Nickname, m.Verified)
			return
		}
	}
}

func newNode(net *memory.Network, name string) *bitchat.Node {
	id, err := identity.Generate()
	if err != nil {
		log.Fatal(err)
	}
	n, err := bitchat.New(bitchat.Config{
		Identity:   id,
		Nickname:   name,
		Transports: []transport.Transport{net.Endpoint(name)},
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := n.Start(); err != nil {
		log.Fatal(err)
	}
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
