// End-to-end encrypted private messages with delivery and read receipts.
//
//	go run ./examples/02-private-chat
package main

import (
	"bytes"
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
	defer alice.Close()
	defer bob.Close()
	net.Connect("alice", "bob")
	waitForPeer(alice, bob.ID())

	// 1. Send. The first message triggers the ML-KEM-768 handshake automatically.
	msgID, err := alice.SendPrivate(bob.ID(), "meet at the north gate")
	if err != nil {
		log.Fatal(err)
	}

	// 2. Both sides get a SessionEstablished event with the same handshake hash.
	sa := next[bitchat.SessionEstablished](alice)
	sb := next[bitchat.SessionEstablished](bob)
	fmt.Println("session established, hashes match:", bytes.Equal(sa.HandshakeHash, sb.HandshakeHash))
	fmt.Println("alice sees bob's fingerprint:", sa.Fingerprint == bob.Fingerprint())

	// 3. Bob reads it.
	m := next[bitchat.PrivateMessage](bob)
	fmt.Printf("bob: [private] %s: %s\n", m.Nickname, m.Text)

	// 4. Alice gets "delivered" automatically, then "read" when bob says so.
	d := next[bitchat.Delivered](alice)
	fmt.Println("alice: delivered", d.MessageID == msgID)

	bob.SendReadReceipt(alice.ID(), m.ID)
	r := next[bitchat.ReadReceipt](alice)
	fmt.Println("alice: read", r.MessageID == msgID)

	// 5. Reply uses the existing session (no new handshake).
	bob.SendPrivate(alice.ID(), "see you there")
	fmt.Println("alice: [private] bob:", next[bitchat.PrivateMessage](alice).Text)
}

// next returns the next event of type T, skipping others.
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
