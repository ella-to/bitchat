package bitchat

import (
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ws"
)

// ways joins A and B over the named transports, and waits until each hears
// the other on all of them.
func ways(t *testing.T, r Routes, names ...string) (a, b *testNode, ends map[string]*wireEnd) {
	t.Helper()
	ends = map[string]*wireEnd{}
	x, y := wirePair(names[0], time.Millisecond)
	ends[names[0]] = x
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": x, "B": y}, func(c *Config) {
		c.Routes = r
		c.AnnounceInterval = time.Second
		c.PeerTimeout = time.Minute
	})
	a, b = nodes["A"], nodes["B"]
	for _, name := range names[1:] {
		x, y := wirePair(name, time.Millisecond)
		ends[name] = x
		if err := a.AddTransport(x); err != nil {
			t.Fatal(err)
		}
		if err := b.AddTransport(y); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(t, 10*time.Second, func() bool {
		r, s := a.Reach(), b.Reach()
		return len(r.By) == len(names) && len(s.By) == len(names)
	})
	a.Connect(b.ID())
	waitFor[SessionEstablished](t, a, 10*time.Second, nil)
	return a, b, ends
}

func sentOver(t *testing.T, a *testNode, id string) []string {
	t.Helper()
	return waitFor(t, a, 10*time.Second, func(s Sent) bool { return s.MessageID == id }).Transports
}

// In order: the first way only, while it works; else the next, then the
// next. Where the peer is deaf, nothing says so but the missing receipt.
func TestRoutesInOrder(t *testing.T) {
	a, b, ends := ways(t, Routes{Mode: RouteInOrder, Order: []string{"ble", "lan", "relay2", "relay1"}}, "relay1", "relay2", "lan", "ble")

	id, err := a.SendPrivate(b.ID(), "near")
	if err != nil {
		t.Fatal(err)
	}
	if got := sentOver(t, a, id); !slices.Equal(got, []string{"ble"}) {
		t.Errorf("sent over %v, want ble", got)
	}
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })

	ends["ble"].mute, ends["lan"].mute = true, true
	id, _ = a.SendPrivate(b.ID(), "through the second relay")
	for _, want := range []string{"ble", "lan", "relay2"} {
		if got := sentOver(t, a, id); !slices.Equal(got, []string{want}) {
			t.Errorf("sent over %v, want %s", got, want)
		}
	}
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })

	a.SetRoutes(Routes{Mode: RouteInOrder, Order: []string{"relay1"}})
	id, _ = a.SendPrivate(b.ID(), "changed")
	if got := sentOver(t, a, id); !slices.Equal(got, []string{"relay1"}) {
		t.Errorf("sent over %v, want relay1", got)
	}
	waitFor(t, b, 5*time.Second, func(m PrivateMessage) bool { return m.Text == "changed" })
}

// Everywhere: at once on every way, so one that works is enough, and one
// copy arrives.
func TestRoutesEverywhere(t *testing.T) {
	a, b, ends := ways(t, Routes{Mode: RouteEverywhere}, "relay", "lan", "ble")
	ends["relay"].mute, ends["ble"].mute = true, true
	start := time.Now()
	id, _ := a.SendPrivate(b.ID(), "once")
	if got := sentOver(t, a, id); len(got) != 3 {
		t.Errorf("sent over %v, want all three", got)
	}
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
	a.mu.Lock()
	waiting := len(a.deliveries)
	a.mu.Unlock()
	if waiting != 0 {
		t.Errorf("%d messages still followed after their receipt", waiting)
	}
	ends["relay"].mute, ends["ble"].mute = false, false
	id, _ = a.SendPrivate(b.ID(), "copies")
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })
	time.Sleep(300 * time.Millisecond)
	got := 0
	for len(b.evs) > 0 {
		b.backlog = append(b.backlog, <-b.evs)
	}
	for _, ev := range b.backlog {
		if m, ok := ev.(PrivateMessage); ok && m.Text == "copies" {
			got++
		}
	}
	if got != 1 {
		t.Errorf("%d copies shown", got)
	}
}

// Without a link, a message has not been sent, and nothing says it was.
func TestSentOnlyOnceItLeft(t *testing.T) {
	a, b, ends := ways(t, Routes{Mode: RouteEverywhere}, "ble")
	handler{a.Node}.LinkDown(ends["ble"], "peer")
	id, _ := a.SendPrivate(b.ID(), "alone")
	time.Sleep(300 * time.Millisecond)
	for len(a.evs) > 0 {
		if s, ok := (<-a.evs).(Sent); ok && s.MessageID == id {
			t.Fatal("sent over nothing")
		}
	}
	handler{a.Node}.LinkUp(ends["ble"], "peer", transport.LinkInfo{})
	sentOver(t, a, id) // the follow-up takes it along
	waitFor(t, b, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "alone" })
}

// A peer that looks online but is gone: the message is left with couriers.
func TestUnansweredMessageIsLeftWithCouriers(t *testing.T) {
	a, b, ends := ways(t, Routes{Mode: RouteEverywhere}, "relay")
	waitUntil(t, 10*time.Second, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.hasOfflineKeyLocked(b.ID())
	})
	ends["relay"].mute = true
	var envelopes int
	sent := ends["relay"].sent.Load()
	a.SendPrivate(b.ID(), "for later")
	waitUntil(t, 12*time.Second, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return len(a.deliveries) == 0
	})
	envelopes = int(ends["relay"].sent.Load() - sent)
	if envelopes < 3 { // the message, again everywhere, and the envelope
		t.Errorf("%d frames sent", envelopes)
	}
}

// Who is on which relay, and how many: relays don't count themselves, and
// a newcomer knows at once, also of people it knows from the other relay.
func TestReachThroughRelays(t *testing.T) {
	relay := func() (string, *ws.Server) {
		id, _ := identity.Generate()
		srv := ws.NewServer(ws.ServerConfig{MaxPerIP: 50})
		n, err := New(Config{Identity: id, Nickname: "relay", Transports: []transport.Transport{srv}, Transparent: true, Courier: true, Capabilities: protocol.CapRelay})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for range n.Events() {
			}
		}()
		if err := n.Start(); err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(srv)
		t.Cleanup(func() { n.Close(); hs.Close() })
		return "ws" + hs.URL[4:], srv
	}
	one, _ := relay()
	two, _ := relay()
	person := func(urls ...string) *Node {
		id, _ := identity.Generate()
		var ts []transport.Transport
		for _, u := range urls {
			ts = append(ts, ws.NewClient(u, ws.ClientConfig{}))
		}
		n, err := New(Config{Identity: id, Transports: ts})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for range n.Events() {
			}
		}()
		if err := n.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	// People on the other relay may be known too, through someone on both.
	want := func(who string, n *Node, people, on1, on2 int) {
		t.Helper()
		var r Reach
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if r = n.Reach(); r.People-r.Further == people && r.By["ws:"+one] == on1 && r.By["ws:"+two] == on2 {
				return
			}
		}
		t.Errorf("%s: %+v, want %d people near, %d and %d", who, r, people, on1, on2)
	}
	a := person(one)
	want("alone", a, 0, 0, 0)
	b := person(one, two)
	c := person(two)
	want("a", a, 1, 1, 0)
	want("b", b, 2, 1, 1)
	want("c", c, 1, 0, 1)
	d := person(one, two)
	want("a newcomer on both", d, 3, 2, 2)
	want("a", a, 2, 2, 0)
}
