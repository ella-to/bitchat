// The smallest real chat client: Bluetooth or LAN, stdin to mesh.
//
//	go run ./examples/05-chat -nick ali            # Bluetooth LE
//	go run ./examples/05-chat -nick ali -lan       # LAN multicast, no Bluetooth needed
//
// Run it on two machines (or twice on one machine with -lan).
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
	"ella.to/bitchat/transport/udp"
)

func main() {
	nick := flag.String("nick", "", "nickname")
	lan := flag.Bool("lan", false, "use LAN multicast instead of Bluetooth")
	idFile := flag.String("id", "chat.id", "identity file")
	flag.Parse()

	id, err := identity.LoadOrCreate(*idFile) // same file = same identity next time
	if err != nil {
		log.Fatal(err)
	}

	var t transport.Transport
	if *lan {
		t, err = udp.New(udp.Config{})
	} else {
		t, err = ble.New(ble.Config{})
	}
	if err != nil {
		log.Fatal(err)
	}

	node, err := bitchat.New(bitchat.Config{Identity: id, Nickname: *nick, Transports: []transport.Transport{t}})
	if err != nil {
		log.Fatal(err)
	}
	if err := node.Start(); err != nil {
		log.Fatal(err)
	}
	defer node.Close()
	fmt.Println("you are", node.Nickname(), node.ID())

	go func() {
		for ev := range node.Events() {
			switch e := ev.(type) {
			case bitchat.PeerJoined:
				fmt.Println("*", e.Peer.Nickname, "joined")
			case bitchat.PeerLeft:
				fmt.Println("*", e.Nickname, "left")
			case bitchat.PublicMessage:
				fmt.Printf("<%s> %s\n", e.Nickname, e.Text)
			}
		}
	}()

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		if err := node.SendPublic(in.Text()); err != nil {
			fmt.Println("!", err)
		}
	}
}
