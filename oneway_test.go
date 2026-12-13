package bitchat

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ella.to/bitchat/transport"
)

// wireEnd is one end of a link between two nodes. mute drops what this end
// sends, without an error: an iPhone without Apple's multicast entitlement
// hears the local network but cannot speak on it.
type wireEnd struct {
	name  string
	delay time.Duration
	mute  bool
	sent  atomic.Int64
	mu    sync.Mutex
	h     transport.Handler
	done  bool
	peer  *wireEnd
	q     chan []byte
}

func wirePair(name string, delay time.Duration) (*wireEnd, *wireEnd) {
	a := &wireEnd{name: name, delay: delay, q: make(chan []byte, 4096)}
	b := &wireEnd{name: name, delay: delay, q: make(chan []byte, 4096)}
	a.peer, b.peer = b, a
	return a, b
}

func (w *wireEnd) Name() string { return w.name }
func (w *wireEnd) Start(h transport.Handler) error {
	w.mu.Lock()
	w.h = h
	w.mu.Unlock()
	go func() { // in order, like a radio
		for f := range w.q {
			time.Sleep(w.delay)
			w.peer.mu.Lock()
			h, done := w.peer.h, w.peer.done
			w.peer.mu.Unlock()
			if h != nil && !done {
				h.Frame(w.peer, "peer", f)
			}
		}
	}()
	h.LinkUp(w, "peer", transport.LinkInfo{Shared: w.name == "lan"})
	return nil
}
func (w *wireEnd) Send(_ transport.LinkID, f []byte) error {
	w.sent.Add(1)
	if w.mute {
		return nil
	}
	select {
	case w.q <- append([]byte(nil), f...):
		return nil
	default:
		return transport.ErrQueueFull
	}
}
func (w *wireEnd) Close() error {
	w.mu.Lock()
	w.done = true
	w.mu.Unlock()
	return nil
}

// oneWayPair joins A and B by a slow radio that works both ways and a fast
// local network on which A hears B, but B never hears A.
func oneWayPair(t *testing.T, opts ...func(*Config)) (a, b *testNode) {
	t.Helper()
	radioA, radioB := wirePair("radio", 2*time.Millisecond)
	lanA, lanB := wirePair("lan", 0)
	lanA.mute = true
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": radioA, "B": radioB}, opts...)
	a, b = nodes["A"], nodes["B"]
	if err := a.AddTransport(lanA); err != nil {
		t.Fatal(err)
	}
	if err := b.AddTransport(lanB); err != nil {
		t.Fatal(err)
	}
	waitPeer(t, a, b.ID())
	waitPeer(t, b, a.ID())
	// B's next announces reach A over the local network first.
	waitUntil(t, 10*time.Second, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		p := a.peers[b.ID()]
		return p != nil && p.direct != nil && p.direct.t.Name() == "lan"
	})
	return
}

// A link we hear a neighbour on is no proof that it hears us there: what is
// meant for it must also take the other links it is heard on.
func TestOneWayLinkDoesNotSwallowDirectedTraffic(t *testing.T) {
	t.Run("the deaf side writes first", func(t *testing.T) {
		a, b := oneWayPair(t)
		if err := a.SendData(b.ID(), []byte("hello")); err != nil {
			t.Fatal(err)
		}
		waitFor(t, b, 5*time.Second, func(d DataReceived) bool { return string(d.Data) == "hello" })
		if err := b.SendData(a.ID(), []byte("welcome")); err != nil {
			t.Fatal(err)
		}
		waitFor(t, a, 5*time.Second, func(d DataReceived) bool { return string(d.Data) == "welcome" })
	})
	t.Run("the deaf side answers", func(t *testing.T) {
		a, b := oneWayPair(t)
		if err := b.SendData(a.ID(), []byte("hello")); err != nil {
			t.Fatal(err)
		}
		waitFor(t, a, 5*time.Second, func(d DataReceived) bool { return string(d.Data) == "hello" })
	})
}

// A neighbour heard on two links of one kind (both Bluetooth roles connect)
// gets one copy, not two: the radio is the bottleneck.
func TestDirectedTrafficIsNotDoubledOnOneTransport(t *testing.T) {
	radioA, radioB := wirePair("radio", 0)
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": radioA, "B": radioB})
	a, b := nodes["A"], nodes["B"]
	waitPeer(t, a, b.ID())
	waitPeer(t, b, a.ID())
	a.mu.Lock()
	p := a.peers[b.ID()]
	second := linkKey{radioA, "second"}
	a.links[second] = &link{key: second}
	p.heardOn(second, time.Now())
	to := b.ID()
	outs := a.routeLocked([]byte("x"), &to, nil)
	a.mu.Unlock()
	if len(outs) != 1 {
		t.Fatalf("%d copies on one transport", len(outs))
	}
}

// Something written to someone out of range is delivered as soon as they
// turn up, not when the handshake that went nowhere times out.
func TestPendingSessionStartsWhenPeerAppears(t *testing.T) {
	radioA, radioB := wirePair("radio", 0)
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": radioA})
	later := newTestNodesWith(t, map[string]transport.Transport{"B": newRawLink()})
	a, b := nodes["A"], later["B"]
	if err := a.SendData(b.ID(), []byte("hello")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(restartHandshakeAfter + 100*time.Millisecond)
	start := time.Now()
	if err := b.AddTransport(radioB); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 8*time.Second, func(d DataReceived) bool { return string(d.Data) == "hello" })
	t.Logf("delivered %v after it came into range", time.Since(start).Round(time.Millisecond))
}
