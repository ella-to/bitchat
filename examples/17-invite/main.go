// Two privacy-mode nodes that never met become contacts with an invite.
// Neither answers strangers, and neither identity goes on the air.
//
//	go run ./examples/17-invite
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
	alice, bob := newNode(net, "alice"), newNode(net, "bob")
	defer alice.Close()
	defer bob.Close()
	net.Connect("alice", "bob")

	// Without an invite they are strangers: bob cannot even try.
	time.Sleep(500 * time.Millisecond)
	err := bob.Connect(alice.Address())
	fmt.Println("bob connects to an unknown address:", err)

	// Alice shows bob a QR code (65 bytes).
	invite, _ := alice.CreateInvite(0)
	fmt.Printf("invite: %d bytes\n", len(invite))

	id, _ := bob.AcceptInvite(invite)
	fmt.Println("bob accepted an invite from", id)

	s := next[bitchat.SessionEstablished](bob) // pairing completes by itself
	fmt.Println("paired, fingerprint matches the invite:", s.Fingerprint == alice.Fingerprint())

	bob.SendPrivate(alice.ID(), "hi alice")
	fmt.Println("alice got:", next[bitchat.PrivateMessage](alice).Text)
}

func next[T bitchat.Event](n *bitchat.Node) T {
	timeout := time.After(15 * time.Second)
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
	n, err := bitchat.New(bitchat.Config{
		Identity:   id,
		Nickname:   name,
		Transports: []transport.Transport{net.Endpoint(name)},
		Privacy:    true,
	})
	if err != nil {
		log.Fatal(err)
	}
	n.Start()
	return n
}
