// Package memory provides an in-process transport for tests and
// simulations. A Network holds endpoints; Connect creates a bidirectional
// link between two endpoints, letting you build arbitrary topologies.
package memory

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"ella.to/bitchat/transport"
)

// Network is a set of endpoints that can be wired together.
type Network struct {
	mu        sync.Mutex
	endpoints map[string]*Endpoint
	// Latency is added to each delivery (0 = none). Jitter adds a random
	// extra delay in [0, Jitter).
	Latency time.Duration
	Jitter  time.Duration
	// Loss is the probability [0,1) of dropping a frame.
	Loss float64
}

// NewNetwork returns an empty network.
func NewNetwork() *Network { return &Network{endpoints: map[string]*Endpoint{}} }

// Endpoint is one node's transport on the network.
type Endpoint struct {
	net   *Network
	name  string
	mu    sync.Mutex
	h     transport.Handler
	links map[transport.LinkID]*pipe // keyed by peer name
	start chan struct{}
	once  sync.Once
}

type pipe struct {
	q    chan []byte
	done chan struct{}
}

// Endpoint creates (or returns) the endpoint with the given name.
func (n *Network) Endpoint(name string) *Endpoint {
	n.mu.Lock()
	defer n.mu.Unlock()
	if e, ok := n.endpoints[name]; ok {
		return e
	}
	e := &Endpoint{net: n, name: name, links: map[transport.LinkID]*pipe{}, start: make(chan struct{})}
	n.endpoints[name] = e
	return e
}

// Connect links endpoints a and b. Link IDs are the remote endpoint names.
func (n *Network) Connect(a, b string) {
	ea, eb := n.Endpoint(a), n.Endpoint(b)
	pa := ea.addLink(transport.LinkID(b))
	pb := eb.addLink(transport.LinkID(a))
	go eb.pump(transport.LinkID(a), pa) // frames a sends to b arrive at b
	go ea.pump(transport.LinkID(b), pb)
	ea.notifyUp(transport.LinkID(b))
	eb.notifyUp(transport.LinkID(a))
}

// Disconnect removes the link between a and b.
func (n *Network) Disconnect(a, b string) {
	n.Endpoint(a).removeLink(transport.LinkID(b))
	n.Endpoint(b).removeLink(transport.LinkID(a))
}

func (e *Endpoint) addLink(id transport.LinkID) *pipe {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := &pipe{q: make(chan []byte, 4096), done: make(chan struct{})}
	e.links[id] = p
	return p
}

func (e *Endpoint) removeLink(id transport.LinkID) {
	e.mu.Lock()
	p, ok := e.links[id]
	delete(e.links, id)
	h := e.h
	e.mu.Unlock()
	if ok {
		close(p.done)
		if h != nil {
			h.LinkDown(e, id)
		}
	}
}

func (e *Endpoint) notifyUp(id transport.LinkID) {
	go func() {
		<-e.start
		e.mu.Lock()
		h, ok := e.h, e.links[id] != nil
		e.mu.Unlock()
		if ok {
			h.LinkUp(e, id, transport.LinkInfo{})
		}
	}()
}

// pump delivers frames written into p (by the remote side) to e's handler.
func (e *Endpoint) pump(from transport.LinkID, p *pipe) {
	<-e.start
	for {
		select {
		case <-p.done:
			return
		case f := <-p.q:
			if d := e.net.Latency; d > 0 || e.net.Jitter > 0 {
				j := time.Duration(0)
				if e.net.Jitter > 0 {
					j = rand.N(e.net.Jitter)
				}
				time.Sleep(d + j)
			}
			e.mu.Lock()
			h := e.h
			e.mu.Unlock()
			h.Frame(e, from, f)
		}
	}
}

// Name implements transport.Transport.
func (e *Endpoint) Name() string { return "memory:" + e.name }

// Start implements transport.Transport.
func (e *Endpoint) Start(h transport.Handler) error {
	e.mu.Lock()
	e.h = h
	e.mu.Unlock()
	e.once.Do(func() { close(e.start) })
	return nil
}

// Send implements transport.Transport. Each link owns an outbound pipe
// that the remote endpoint's pump goroutine drains, preserving order.
func (e *Endpoint) Send(id transport.LinkID, frame []byte) error {
	e.mu.Lock()
	p, ok := e.links[id]
	e.mu.Unlock()
	if !ok {
		return transport.ErrUnknownLink
	}
	if e.net.Loss > 0 && rand.Float64() < e.net.Loss {
		return nil
	}
	select {
	case p.q <- append([]byte(nil), frame...):
		return nil
	default:
		return fmt.Errorf("memory: %w", transport.ErrQueueFull)
	}
}

// Close implements transport.Transport.
func (e *Endpoint) Close() error {
	e.mu.Lock()
	ids := make([]transport.LinkID, 0, len(e.links))
	for id := range e.links {
		ids = append(ids, id)
	}
	e.mu.Unlock()
	for _, id := range ids {
		e.net.Disconnect(e.name, string(id))
	}
	return nil
}
