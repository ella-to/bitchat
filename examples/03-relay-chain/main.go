// A private message across a chain of relays. Relays forward ciphertext
// they cannot read.
//
//	n0 ── n1 ── n2 ── n3 ── n4 ── n5
//
//	go run ./examples/03-relay-chain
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

const hops = 6 // TTL is 7, so up to 7 hops work

func main() {
	net := memory.NewNetwork()
	net.Latency = 5 * time.Millisecond // a bit of radio delay per hop

	nodes := make([]*bitchat.Node, hops)
	for i := range nodes {
		nodes[i] = newNode(net, fmt.Sprintf("n%d", i))
		defer nodes[i].Close()
	}
	for i := 1; i < hops; i++ {
		net.Connect(fmt.Sprintf("n%d", i-1), fmt.Sprintf("n%d", i))
	}

	first, last := nodes[0], nodes[hops-1]
	waitForPeer(first, last.ID())

	fmt.Println("peer table of n0:")
	for _, p := range first.Peers() {
		fmt.Printf("  %-3s %s direct=%-5v\n", p.Nickname, p.ID, p.Direct)
	}

	start := time.Now()
	first.SendPrivate(last.ID(), "hello from the other end")

	for ev := range last.Events() {
		if m, ok := ev.(bitchat.PrivateMessage); ok {
			fmt.Printf("%s received %q after %v (handshake + message over %d hops)\n",
				last.Nickname(), m.Text, time.Since(start).Round(time.Millisecond), hops-1)
			return
		}
	}
}

func newNode(net *memory.Network, name string) *bitchat.Node {
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{
		Identity:    id,
		Nickname:    name,
		Transports:  []transport.Transport{net.Endpoint(name)},
		RelayJitter: 10 * time.Millisecond,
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
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if p, ok := n.Peer(id); ok && p.Online {
			return
		}
	}
	log.Fatalf("peer %s not found", id)
}
