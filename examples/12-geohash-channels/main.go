// Named and location (geohash) channels.
//
//	go run ./examples/12-geohash-channels
package main

import (
	"fmt"
	"log"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/geohash"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

func main() {
	net := memory.NewNetwork()
	alice, bob := newNode(net, "alice"), newNode(net, "bob")
	defer alice.Close()
	defer bob.Close()
	net.Connect("alice", "bob")
	waitForPeer(bob, alice.ID())

	// Toronto, neighbourhood level (~1.2 km cells).
	lat, lon := 43.6532, -79.3832
	here := bitchat.GeohashChannel(lat, lon, geohash.Neighborhood)
	fmt.Println("my location channel:", here)

	// bob listens to his cell and the 8 around it, plus #general.
	bob.JoinChannel(bitchat.NearbyChannels(lat, lon, geohash.Neighborhood)...)
	bob.JoinChannel("general")

	alice.SendChannel(here, "coffee at the square?")
	alice.SendChannel("general", "hi all")
	alice.SendChannel("random", "bob did not join this one")

	for range 2 {
		m := next[bitchat.ChannelMessage](bob)
		fmt.Printf("bob [#%s] <%s> %s\n", m.Channel, m.Nickname, m.Text)
	}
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

func newNode(net *memory.Network, name string) *bitchat.Node {
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{Identity: id, Nickname: name, Transports: []transport.Transport{net.Endpoint(name)}})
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
