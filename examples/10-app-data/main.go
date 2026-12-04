// Build your own protocol on top: SendData carries opaque, end-to-end
// encrypted bytes. Here: a tiny JSON request/response "location share".
//
//	go run ./examples/10-app-data
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

type Msg struct {
	Kind string  `json:"kind"` // "where?" or "here"
	Lat  float64 `json:"lat,omitempty"`
	Lon  float64 `json:"lon,omitempty"`
}

func main() {
	net := memory.NewNetwork()
	alice := newNode(net, "alice")
	bob := newNode(net, "bob")
	defer alice.Close()
	defer bob.Close()
	net.Connect("alice", "bob")
	waitForPeer(alice, bob.ID())

	// bob answers location requests.
	go func() {
		for ev := range bob.Events() {
			d, ok := ev.(bitchat.DataReceived)
			if !ok {
				continue
			}
			var m Msg
			if json.Unmarshal(d.Data, &m) == nil && m.Kind == "where?" {
				reply, _ := json.Marshal(Msg{Kind: "here", Lat: 43.6532, Lon: -79.3832})
				bob.SendData(d.From, reply)
			}
		}
	}()

	req, _ := json.Marshal(Msg{Kind: "where?"})
	alice.SendData(bob.ID(), req)

	timeout := time.After(10 * time.Second)
	for {
		select {
		case ev := <-alice.Events():
			if d, ok := ev.(bitchat.DataReceived); ok {
				var m Msg
				json.Unmarshal(d.Data, &m)
				fmt.Printf("bob is at %.4f, %.4f\n", m.Lat, m.Lon)
				return
			}
		case <-timeout:
			log.Fatal("no reply")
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
