// Private groups: create, chat, remove a member (key rotates).
//
//	go run ./examples/11-groups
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
	alice, bob, carol := newNode(net, "alice"), newNode(net, "bob"), newNode(net, "carol")
	defer alice.Close()
	defer bob.Close()
	defer carol.Close()
	net.Connect("alice", "bob")
	net.Connect("bob", "carol")
	waitForPeer(alice, carol.ID())

	// alice creates the group; keys go to members over PQ sessions.
	gid, _ := alice.CreateGroup("hiking", bob.ID(), carol.ID())
	next[bitchat.GroupJoined](bob)
	next[bitchat.GroupJoined](carol)
	fmt.Println("group created:", gid)

	alice.SendGroup(gid, "meet at 7am")
	fmt.Println("bob   got:", next[bitchat.GroupMessage](bob).Text)
	fmt.Println("carol got:", next[bitchat.GroupMessage](carol).Text)

	// Remove carol: a new key is issued to the rest.
	alice.RemoveGroupMembers(gid, carol.ID())
	next[bitchat.GroupRemoved](carol)
	u := next[bitchat.GroupUpdated](bob)
	fmt.Printf("carol removed, key epoch now %d, members %d\n", u.Group.Epoch, len(u.Group.Members))

	alice.SendGroup(gid, "carol can't read this")
	fmt.Println("bob   got:", next[bitchat.GroupMessage](bob).Text)

	// Persist groups (contains keys: store encrypted).
	blob, _ := bob.ExportGroups()
	fmt.Println("exported", len(blob), "bytes of group state")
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
