// Privacy mode: rotating addresses. Friends recognise you; strangers see
// unlinkable anonymous peers.
//
//	go run ./examples/15-privacy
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
	alice := newNode(net, "alice", true) // privacy mode
	friend := newNode(net, "friend", false)
	stranger := newNode(net, "stranger", false)
	defer alice.Close()
	defer friend.Close()
	defer stranger.Close()
	net.Connect("alice", "friend")
	net.Connect("alice", "stranger")
	waitForPeer(alice, friend.ID())

	// A session makes friend a contact (it receives alice's recognition secret).
	alice.Connect(friend.ID())
	next[bitchat.SessionEstablished](friend)
	time.Sleep(500 * time.Millisecond)

	for i := range 3 {
		addr := alice.Address()
		fmt.Printf("epoch %d: alice transmits as %s (identity %s never on air)\n", i, addr, alice.ID())
		for alice.Address() == addr {
			time.Sleep(50 * time.Millisecond)
		}
	}
	time.Sleep(300 * time.Millisecond)

	p, _ := friend.Peer(alice.ID())
	fmt.Printf("friend still recognises alice: online=%v nickname=%q\n", p.Online, p.Nickname)

	friend.SendPrivate(alice.ID(), "still reachable after rotation")
	fmt.Println("alice got:", next[bitchat.PrivateMessage](alice).Text)

	_, known := stranger.Peer(alice.ID())
	anon := 0
	for _, sp := range stranger.Peers() {
		if sp.Anonymous {
			anon++
		}
	}
	fmt.Printf("stranger knows alice's identity: %v (sees %d anonymous peer(s))\n", known, anon)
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

func newNode(net *memory.Network, name string, privacy bool) *bitchat.Node {
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{
		Identity:     id,
		Nickname:     name,
		Transports:   []transport.Transport{net.Endpoint(name)},
		Privacy:      privacy,
		PrivacyEpoch: 2 * time.Second, // default 15 minutes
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
