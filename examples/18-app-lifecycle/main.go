// The lifecycle of a messaging app built on bitchat: restore state, run,
// save state when it changes, survive being killed.
//
// bob's app is closed while alice writes to him. Because bob saved his state,
// the restarted app can read the message that waited at the courier, and
// cannot be tricked into showing it twice.
//
//	go run ./examples/18-app-lifecycle
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// App is the part of your app that owns the node.
type App struct {
	Node  *bitchat.Node
	dir   string
	mu    sync.Mutex
	inbox chan bitchat.PrivateMessage
}

// Open restores everything from dir and starts the node.
func Open(dir, nickname string, t transport.Transport, courier bool) *App {
	os.MkdirAll(dir, 0o700)

	// 1. The identity: one 32-byte seed. On a phone keep it in the
	//    Keychain / Keystore, never in a plain file.
	id, err := identity.LoadOrCreate(filepath.Join(dir, "identity"))
	if err != nil {
		log.Fatal(err)
	}

	node, err := bitchat.New(bitchat.Config{
		Identity:   id,
		Nickname:   nickname,
		Transports: []transport.Transport{t},
		Courier:    courier,

		// Recommended for a messaging app:
		RejectUnsigned:               true, // no unsigned messages under someone's name
		RequireOfflineForwardSecrecy: true, // offline messages only under ratcheting keys

		AnnounceInterval: time.Second, // demo only: fast presence
		PeerTimeout:      3 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	a := &App{Node: node, dir: dir, inbox: make(chan bitchat.PrivateMessage, 16)}

	// 2. Restore saved state BEFORE Start.
	a.restore("contacts", node.ImportContacts)  // secrets: offline keys, recognition, pins
	a.restore("groups", node.ImportGroups)      // secrets: group keys
	a.restore("replay", node.ImportReplayState) // what was already delivered
	a.restore("carried", node.ImportCarried)    // what we carry for others

	if err := node.Start(); err != nil {
		log.Fatal(err)
	}
	go a.events()
	return a
}

func (a *App) restore(name string, load func([]byte) error) {
	b, err := os.ReadFile(filepath.Join(a.dir, name))
	if err != nil {
		return // first run
	}
	if err := load(b); err != nil {
		log.Printf("%s: %v", name, err)
	}
}

func (a *App) save(name string, export func() ([]byte, error)) {
	b, err := export()
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Write-then-rename so a crash never leaves half a file. Encrypt
	// "contacts" and "groups" at rest in a real app.
	tmp := filepath.Join(a.dir, name+".tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, filepath.Join(a.dir, name))
	}
}

// 3. Always drain Events, and save when the node says state changed.
func (a *App) events() {
	for ev := range a.Node.Events() {
		switch e := ev.(type) {
		case bitchat.ContactsChanged:
			a.save("contacts", a.Node.ExportContacts) // keys only in memory die with the app
		case bitchat.GroupJoined, bitchat.GroupUpdated, bitchat.GroupRemoved:
			a.save("groups", a.Node.ExportGroups)
		case bitchat.PrivateMessage:
			a.save("replay", a.Node.ExportReplayState) // so it cannot be replayed after a restart
			a.inbox <- e                               // your app: store by e.ID (it is unique)
		}
	}
}

// Close saves everything and stops the node (also call SaveAll when a phone
// app goes to the background).
func (a *App) Close() {
	a.SaveAll()
	a.Node.Close()
}

func (a *App) SaveAll() {
	a.save("contacts", a.Node.ExportContacts)
	a.save("groups", a.Node.ExportGroups)
	a.save("replay", a.Node.ExportReplayState)
	a.save("carried", a.Node.ExportCarried)
}

func main() {
	root, _ := os.MkdirTemp("", "bitchat-app-")
	defer os.RemoveAll(root)
	net := memory.NewNetwork()

	alice := Open(filepath.Join(root, "alice"), "alice", net.Endpoint("alice"), false)
	courier := Open(filepath.Join(root, "courier"), "courier", net.Endpoint("courier"), true)
	bob := Open(filepath.Join(root, "bob"), "bob", net.Endpoint("bob"), false)
	defer alice.Close()
	defer courier.Close()
	net.Connect("alice", "courier")
	net.Connect("courier", "bob")
	bobID := bob.Node.ID()
	waitOnline(alice, bobID, true)

	// They talk once while both are online. This is when keys for offline
	// messages are exchanged (and saved, through ContactsChanged).
	alice.Node.SendPrivate(bobID, "hi bob")
	fmt.Println("bob (live):", (<-bob.inbox).Text)
	time.Sleep(time.Second)

	fmt.Println("bob's app is closed")
	bob.Close()
	net.Disconnect("courier", "bob")
	waitOnline(alice, bobID, false)

	alice.Node.SendPrivate(bobID, "sent while your app was closed")
	time.Sleep(time.Second)
	fmt.Printf("courier holds %d envelope it cannot read\n", courier.Node.Stats().CourierEnvelopes)

	fmt.Println("bob's app starts again, same identity, restored state")
	bob = Open(filepath.Join(root, "bob"), "bob", net.Endpoint("bob"), false)
	defer bob.Close()
	net.Connect("courier", "bob")
	m := <-bob.inbox
	fmt.Printf("bob (after restart): %q via courier: %v\n", m.Text, m.ViaCourier)
}

func waitOnline(a *App, id bitchat.PeerID, want bool) {
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if p, _ := a.Node.Peer(id); p.Online == want {
			return
		}
	}
	log.Fatal("peer state did not change")
}
