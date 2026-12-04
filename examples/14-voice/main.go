// Push-to-talk. bitchat carries encoded frames; your app does the codec
// (Opus via AVAudioEngine / MediaCodec). Here fake 20 ms frames.
//
//	go run ./examples/14-voice
package main

import (
	"fmt"
	"log"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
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

	// Public burst: everyone within 3 hops hears it.
	vs := alice.StartVoice(nil, protocol.CodecOpus)
	for i := range 50 { // 1 second of audio
		vs.Write([]byte(fmt.Sprintf("opus%02d", i)))
		time.Sleep(time.Millisecond)
	}
	vs.Close()

	frames := 0
	for ev := range bob.Events() {
		switch e := ev.(type) {
		case bitchat.VoiceFrame:
			frames += len(e.Frames) // feed a jitter buffer ordered by e.Seq
		case bitchat.VoiceEnd:
			fmt.Printf("bob heard %d frames in %d packets from %s (signature verified: %v)\n",
				frames, e.Packets, e.Nickname, e.Verified)
			return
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
