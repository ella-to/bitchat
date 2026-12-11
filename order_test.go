package bitchat

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
)

// chaosLink is one end of a link that delivers every frame after its own
// random delay, so frames overtake each other. (The memory network delays
// frames one after another on a link and never reorders them.)
type chaosLink struct {
	name  string
	delay time.Duration
	mu    sync.Mutex
	h     transport.Handler
	peer  *chaosLink
	done  bool
}

func chaosPair(delay time.Duration) (*chaosLink, *chaosLink) {
	a, b := &chaosLink{name: "a", delay: delay}, &chaosLink{name: "b", delay: delay}
	a.peer, b.peer = b, a
	return a, b
}

func (c *chaosLink) Name() string { return "chaos:" + c.name }
func (c *chaosLink) Start(h transport.Handler) error {
	c.mu.Lock()
	c.h = h
	c.mu.Unlock()
	h.LinkUp(c, "peer", transport.LinkInfo{})
	return nil
}
func (c *chaosLink) Send(_ transport.LinkID, f []byte) error {
	f = append([]byte(nil), f...)
	p := c.peer
	go func() {
		time.Sleep(rand.N(c.delay))
		p.mu.Lock()
		h, done := p.h, p.done
		p.mu.Unlock()
		if h != nil && !done {
			h.Frame(p, "peer", f)
		}
	}()
	return nil
}
func (c *chaosLink) Close() error {
	c.mu.Lock()
	c.done = true
	c.mu.Unlock()
	return nil
}

func chaosNodes(t *testing.T, delay time.Duration, opts ...func(*Config)) (a, b *testNode) {
	t.Helper()
	la, lb := chaosPair(delay)
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": la, "B": lb}, opts...)
	a, b = nodes["A"], nodes["B"]
	waitPeer(t, a, b.ID())
	waitPeer(t, b, a.ID())
	return
}

// collect gathers private messages until want arrived or the time is up.
func collect(tn *testNode, want int, d time.Duration) (texts []string) {
	deadline := time.After(d)
	take := func(ev Event) {
		if m, ok := ev.(PrivateMessage); ok {
			texts = append(texts, m.Text)
		}
	}
	for _, ev := range tn.backlog {
		take(ev)
	}
	tn.backlog = nil
	for len(texts) < want {
		select {
		case ev := <-tn.evs:
			take(ev)
		case <-deadline:
			return
		}
	}
	return
}

func exactlyOnce(t *testing.T, who string, got []string, prefix string, n int) (inversions int) {
	t.Helper()
	seen := map[string]int{}
	for _, s := range got {
		seen[s]++
	}
	var missing, dup int
	for i := range n {
		switch c := seen[fmt.Sprintf("%s%d", prefix, i)]; {
		case c == 0:
			missing++
		case c > 1:
			dup++
		}
	}
	if missing != 0 || dup != 0 {
		t.Errorf("%s: %d of %d messages missing, %d shown twice", who, missing, n, dup)
	}
	last := -1
	for _, s := range got {
		var i int
		fmt.Sscanf(s[len(prefix):], "%d", &i)
		if i < last {
			inversions++
		}
		last = max(last, i)
	}
	return
}

// Private messages over a link that reorders frames: every message arrives
// exactly once, but not in the order it was sent.
func TestPrivateMessagesOverReorderingLink(t *testing.T) {
	a, b := chaosNodes(t, 30*time.Millisecond)
	if _, err := a.SendPrivate(b.ID(), "first"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "first" })
	const n = 300
	for i := range n {
		if _, err := a.SendPrivate(b.ID(), fmt.Sprintf("m%d", i)); err != nil {
			t.Fatal(err)
		}
		if i%10 == 9 {
			time.Sleep(2 * time.Millisecond)
		}
	}
	got := collect(b, n, 30*time.Second)
	inv := exactlyOnce(t, "B", got, "m", n)
	t.Logf("%d messages delivered, %d arrived after a later one", len(got), inv)
	if inv == 0 {
		t.Log("note: the link did not reorder anything in this run")
	}
}

// Both sides queue messages before a session exists. The side that
// finishes the handshake by writing its last message sends its queue right
// behind it; those small packets overtake the large handshake message. They
// must be kept until the handshake is done, not dropped.
func TestQueuedMessagesRaceTheHandshake(t *testing.T) {
	const n = 5
	run := func(t *testing.T, a, b *testNode) {
		for i := range n {
			if _, err := a.SendPrivate(b.ID(), fmt.Sprintf("a%d", i)); err != nil {
				t.Fatal(err)
			}
			if _, err := b.SendPrivate(a.ID(), fmt.Sprintf("b%d", i)); err != nil {
				t.Fatal(err)
			}
		}
		gotB := collect(b, n, 10*time.Second)
		gotA := collect(a, n, 10*time.Second)
		exactlyOnce(t, b.name, gotB, "a", n)
		exactlyOnce(t, a.name, gotA, "b", n)
		for _, tn := range []*testNode{a, b} {
			tn.mu.Lock()
			if tn.earlyBytes != 0 {
				t.Errorf("%s still accounts %d bytes of held packets", tn.name, tn.earlyBytes)
			}
			tn.mu.Unlock()
		}
	}
	t.Run("reordering link", func(t *testing.T) {
		a, b := chaosNodes(t, 30*time.Millisecond)
		run(t, a, b)
	})
	t.Run("two relays in between", func(t *testing.T) {
		_, nodes := line(t) // every relay delays each packet by a random time
		a, d := nodes["A"], nodes["D"]
		waitPeer(t, a, d.ID())
		waitPeer(t, d, a.ID())
		run(t, a, d)
	})
}

// Anyone can write a sender address on an encrypted packet, so what is held
// for a running handshake is limited, and released when it ends.
func TestHeldSessionPacketsAreBounded(t *testing.T) {
	a, _ := soloNode(t, "A")
	a.mu.Lock()
	defer a.mu.Unlock()
	s1, s2 := &session{}, &session{}
	for range 100 {
		a.holdEarlyLocked(s1, &protocol.Packet{Payload: make([]byte, 20<<10)})
	}
	if len(s1.early) > maxEarlyPerPeer || s1.earlyBytes > maxEarlyBytesPerPeer {
		t.Fatalf("one peer holds %d packets, %d bytes", len(s1.early), s1.earlyBytes)
	}
	for i := 0; a.earlyBytes < maxEarlyBytesTotal-(64<<10) && i < 1000; i++ {
		a.holdEarlyLocked(&session{}, &protocol.Packet{Payload: make([]byte, 200<<10)})
	}
	a.holdEarlyLocked(s2, &protocol.Packet{Payload: make([]byte, 200<<10)})
	if a.earlyBytes > maxEarlyBytesTotal || len(s2.early) != 0 {
		t.Fatalf("total %d bytes held (limit %d)", a.earlyBytes, maxEarlyBytesTotal)
	}
	before := a.earlyBytes
	if got := a.takeEarlyLocked(s1); len(got) == 0 || a.earlyBytes != before-len(got)*(20<<10) || s1.earlyBytes != 0 {
		t.Fatalf("taking the held packets left the accounting wrong (%d -> %d)", before, a.earlyBytes)
	}
}
