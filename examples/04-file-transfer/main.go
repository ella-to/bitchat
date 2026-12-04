// Public (signed) and private (encrypted) file transfer. Files are split
// into ~512-byte fragments automatically.
//
//	go run ./examples/04-file-transfer
package main

import (
	"crypto/rand"
	"crypto/sha256"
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
	waitForPeer(bob, alice.ID())

	photo := make([]byte, 200_000) // max 1 MiB
	rand.Read(photo)
	fmt.Printf("sending %d bytes, sha256 %x…\n", len(photo), sha256.Sum256(photo))

	// Public: everyone on the mesh gets it, signed with ML-DSA-65.
	alice.SendPublicFile("map.png", "image/png", photo)
	f := next[bitchat.FileReceived](bob)
	fmt.Printf("public  %s %s %d bytes verified=%v sha256 %x…\n",
		f.File.Name, f.File.MIME, len(f.File.Content), f.Verified, sha256.Sum256(f.File.Content))

	// Private: only bob can decrypt it.
	alice.SendPrivateFile(bob.ID(), "notes.txt", "text/plain", []byte("the key is under the mat"))
	f = next[bitchat.FileReceived](bob)
	fmt.Printf("private %s %q private=%v\n", f.File.Name, f.File.Content, f.Private)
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
