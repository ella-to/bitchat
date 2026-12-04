// Simulate a lossy random mesh and measure flood delivery.
//
//	go run ./examples/09-simulation -nodes 25 -loss 0.05
//
// Each simulated link delivers one frame per 5-15 ms, roughly BLE speed.
// Expect seconds, not milliseconds: every node's signed announce is ~6.5 KB
// (14 fragments) and floods the whole mesh, and each signed message adds 8
// fragments. That is the bandwidth price of post-quantum keys.
package main

import (
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

func main() {
	count := flag.Int("nodes", 20, "number of nodes")
	degree := flag.Int("degree", 3, "links per node")
	loss := flag.Float64("loss", 0.05, "frame loss probability")
	msgs := flag.Int("messages", 10, "messages to broadcast")
	wait := flag.Duration("wait", 30*time.Second, "max time to wait for delivery")
	flag.Parse()

	net := memory.NewNetwork()
	net.Latency, net.Jitter = 5*time.Millisecond, 10*time.Millisecond

	nodes := make([]*bitchat.Node, *count)
	var received atomic.Int64
	var wg sync.WaitGroup
	for i := range nodes {
		id, _ := identity.Generate()
		n, err := bitchat.New(bitchat.Config{
			Identity:   id,
			Nickname:   fmt.Sprintf("n%02d", i),
			Transports: []transport.Transport{net.Endpoint(fmt.Sprint(i))},
		})
		if err != nil {
			log.Fatal(err)
		}
		n.Start()
		defer n.Close()
		nodes[i] = n
		wg.Go(func() {
			for ev := range n.Events() {
				if _, ok := ev.(bitchat.PublicMessage); ok {
					received.Add(1)
				}
			}
		})
	}

	// Random connected graph: a ring plus random chords.
	edges := map[[2]int]bool{}
	link := func(a, b int) {
		if a == b || edges[[2]int{min(a, b), max(a, b)}] {
			return
		}
		edges[[2]int{min(a, b), max(a, b)}] = true
		net.Connect(fmt.Sprint(a), fmt.Sprint(b))
	}
	for i := range nodes {
		link(i, (i+1)%len(nodes))
		for range *degree - 2 {
			link(i, rand.IntN(len(nodes)))
		}
	}
	fmt.Printf("%d nodes, %d links\n", len(nodes), len(edges))

	time.Sleep(3 * time.Second) // let announces settle, then turn on loss
	net.Loss = *loss

	start := time.Now()
	for i := range *msgs {
		nodes[rand.IntN(len(nodes))].SendPublic(fmt.Sprintf("message %d", i))
	}
	want := int64(*msgs * (len(nodes) - 1))
	deadline := time.Now().Add(*wait)
	for received.Load() < want && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	fmt.Printf("loss %.0f%%: delivered %d/%d (%.1f%%) in %v\n",
		*loss*100, received.Load(), want, 100*float64(received.Load())/float64(want),
		time.Since(start).Round(time.Millisecond))
}
