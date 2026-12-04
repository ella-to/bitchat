// Write your own BLE radio driver. This is the exact contract the Kotlin
// (Android) and Objective-C (Apple) drivers implement, shown as a fake
// in-process radio with a tiny 23-byte ATT MTU.
//
//	ble.Driver
//	  Start(cfg, events)       advertise + GATT server + scan/connect
//	  Write(link, chunk)       ONE write/notification, in order
//	  Stop()
//
//	events (provided by Go)
//	  LinkUp(link, mtu, shared) a neighbour connected and subscribed
//	  LinkDown(link)
//	  Data(link, chunk)         every received write/notification
//
//	go run ./examples/07-custom-ble-driver
package main

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
)

// FakeRadio is a ble.Driver. Pair two of them to simulate a connection.
type FakeRadio struct {
	name    string
	mu      sync.Mutex
	events  ble.DriverEvents
	remotes map[string]*FakeRadio // link id -> remote radio
	started chan struct{}
}

func NewFakeRadio(name string) *FakeRadio {
	return &FakeRadio{name: name, remotes: map[string]*FakeRadio{}, started: make(chan struct{})}
}

func (r *FakeRadio) Start(cfg ble.DriverConfig, events ble.DriverEvents) error {
	fmt.Printf("[%s] advertising %s\n", r.name, cfg.ServiceUUID)
	r.events = events
	close(r.started)
	return nil
}

func (r *FakeRadio) Write(link string, chunk []byte) error {
	r.mu.Lock()
	remote := r.remotes[link]
	r.mu.Unlock()
	if remote == nil {
		return errors.New("unknown link")
	}
	if len(chunk) > 20 {
		return errors.New("chunk larger than MTU") // Go never does this
	}
	// The remote sees the chunk on the link named after us.
	remote.events.Data("link-to-"+r.name, chunk)
	return nil
}

func (r *FakeRadio) Stop() error { return nil }

// Pair simulates "scan, connect, subscribe" between two radios.
func Pair(a, b *FakeRadio) {
	<-a.started
	<-b.started
	a.mu.Lock()
	a.remotes["link-to-"+b.name] = b
	a.mu.Unlock()
	b.mu.Lock()
	b.remotes["link-to-"+a.name] = a
	b.mu.Unlock()
	const mtu = 23 - 3 // ATT_MTU - 3
	a.events.LinkUp("link-to-"+b.name, mtu, false)
	b.events.LinkUp("link-to-"+a.name, mtu, false)
}

func main() {
	ra, rb := NewFakeRadio("alice"), NewFakeRadio("bob")
	alice := newNode("alice", ra)
	bob := newNode("bob", rb)
	defer alice.Close()
	defer bob.Close()

	Pair(ra, rb)
	waitForPeer(alice, bob.ID())

	// A ~17 KB post-quantum handshake squeezed through 20-byte writes.
	start := time.Now()
	alice.SendPrivate(bob.ID(), "every byte went through 20-byte chunks")
	for ev := range bob.Events() {
		if m, ok := ev.(bitchat.PrivateMessage); ok {
			fmt.Printf("bob: %q (%v)\n", m.Text, time.Since(start).Round(time.Millisecond))
			return
		}
	}
}

func newNode(name string, radio ble.Driver) *bitchat.Node {
	t, err := ble.New(ble.Config{Driver: radio}) // your driver plugs in here
	if err != nil {
		log.Fatal(err)
	}
	id, _ := identity.Generate()
	n, err := bitchat.New(bitchat.Config{Identity: id, Nickname: name, Transports: []transport.Transport{t}})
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
