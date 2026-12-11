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

// A group message reaches a member before the key it needs (the key travels
// in a private session, the message is a broadcast): it is shown as soon as
// the key arrives, once.
func TestGroupMessageBeforeItsKey(t *testing.T) {
	raw := newRawLink()
	var once sync.Once
	a, b := chaosNodes(t, time.Millisecond, func(c *Config) {
		if c.Nickname == "B" {
			once.Do(func() { c.Transports = append(c.Transports, raw) })
		}
	})
	c, _ := soloNode(t, "C") // C is fed by hand, to control the order
	d, _ := soloNode(t, "D")

	// A must know C's and D's keys to invite them.
	for _, n := range []*testNode{c, d} {
		if _, err := a.AddPeer(n.Identity().Public(), n.name); err != nil {
			t.Fatal(err)
		}
		if _, err := b.AddPeer(n.Identity().Public(), n.name); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []*testNode{a, b} {
		if _, err := c.AddPeer(n.Identity().Public(), n.name); err != nil {
			t.Fatal(err)
		}
	}
	gid, err := a.CreateGroup("crew", b.ID(), c.ID(), d.ID())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })

	keyMsg := func() []byte {
		a.mu.Lock()
		defer a.mu.Unlock()
		g := a.groups[gid]
		st := g.state
		enc, err := (&protocol.GroupKeyMessage{State: &st, Key: append([]byte(nil), g.key...)}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	// fromB sends a group message from B and returns its frame, without
	// C seeing it.
	fromB := func(text string) []byte {
		for len(raw.out) > 0 {
			<-raw.out
		}
		if _, err := b.SendGroup(gid, text); err != nil {
			t.Fatal(err)
		}
		return mustFrame(t, raw.nextPacket(t, protocol.TypeGroupMessage, 5*time.Second))
	}
	link := anyLinkOrFake(c)
	got := func(text string) {
		t.Helper()
		m := waitFor(t, c, 5*time.Second, func(m GroupMessage) bool { return m.Text == text })
		if !m.Verified || m.From != b.ID() {
			t.Fatalf("bad message: %+v", m)
		}
	}

	// 1. The first message in a new group beats the invite.
	first := fromB("sent before C had the invite")
	c.receive(link, first)
	noEvent[GroupMessage](t, c, 200*time.Millisecond)
	c.handleGroupKey(a.ID(), protocol.NoiseGroupInvite, keyMsg())
	waitFor(t, c, 5*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })
	got("sent before C had the invite")

	// 2. A removes D: the key rotates to epoch 2. B has it, C not yet.
	if err := a.RemoveGroupMembers(gid, d.ID()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e GroupUpdated) bool { return e.Group.ID == gid && e.Group.Epoch == 2 })
	second := fromB("sent under the new key")
	c.receive(link, second)
	noEvent[GroupMessage](t, c, 200*time.Millisecond)
	c.handleGroupKey(a.ID(), protocol.NoiseGroupUpdate, keyMsg())
	waitFor(t, c, 5*time.Second, func(e GroupUpdated) bool { return e.Group.Epoch == 2 })
	got("sent under the new key")

	// Each was shown once; offering them again changes nothing.
	c.receive(link, first)
	c.receive(link, second)
	noEvent[GroupMessage](t, c, 300*time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.earlyGroup) != 0 || c.earlyGroupBytes != 0 {
		t.Fatalf("%d broadcasts (%d bytes) still held", len(c.earlyGroup), c.earlyGroupBytes)
	}
}

// Every node sees the broadcasts of groups it is not in. Holding them is
// limited, and they never push out what the node's own groups wait for.
func TestHeldGroupBroadcastsAreBounded(t *testing.T) {
	a, _ := soloNode(t, "A")
	a.mu.Lock()
	defer a.mu.Unlock()
	var mine GroupID
	mine[0] = 1
	a.groups[mine] = &group{}
	frame := make([]byte, 4<<10)
	hold := func(g GroupID, epoch uint32) { a.holdGroupLocked(g, epoch, &protocol.Packet{}, frame) }

	for range 5 {
		hold(mine, 2)
	}
	for i := range 2000 { // traffic of 2000 other groups
		var g GroupID
		g[0], g[1], g[2] = 2, byte(i), byte(i>>8)
		hold(g, 1)
	}
	if len(a.earlyGroup) > maxEarlyGroupTotal || a.earlyGroupBytes > maxEarlyGroupBytes {
		t.Fatalf("%d broadcasts, %d bytes held", len(a.earlyGroup), a.earlyGroupBytes)
	}
	if got := a.takeEarlyGroupLocked(mine, 2); len(got) != 5 {
		t.Fatalf("foreign traffic pushed out our own group: %d of 5 left", len(got))
	}
	for range 100 { // one group cannot take the whole store either
		hold(mine, 3)
	}
	if got := a.takeEarlyGroupLocked(mine, 2); len(got) != 0 {
		t.Fatalf("released %d broadcasts of a newer epoch than the key", len(got))
	}
	if got := a.takeEarlyGroupLocked(mine, 3); len(got) != maxEarlyGroupPerGroup {
		t.Fatalf("one group holds %d broadcasts, limit %d", len(got), maxEarlyGroupPerGroup)
	}
	sum := 0
	for _, e := range a.earlyGroup {
		sum += len(e.frame)
	}
	if sum != a.earlyGroupBytes {
		t.Fatalf("accounting: %d bytes held, %d counted", sum, a.earlyGroupBytes)
	}
}
