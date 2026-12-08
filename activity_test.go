package bitchat

import (
	"sync"
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// activityLog records each node's Activity reports.
type activityLog struct {
	mu  sync.Mutex
	got map[string][]Activity
}

func (l *activityLog) record(name string) func(Activity) {
	return func(a Activity) {
		l.mu.Lock()
		l.got[name] = append(l.got[name], a)
		l.mu.Unlock()
	}
}

// wait waits until node name reported an activity matching pred.
func (l *activityLog) wait(t *testing.T, name string, pred func(Activity) bool) Activity {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		for _, a := range l.got[name] {
			if pred(a) {
				l.mu.Unlock()
				return a
			}
		}
		l.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s: no matching activity", name)
	return Activity{}
}

func isMsg(kind ActivityKind) func(Activity) bool {
	return func(a Activity) bool { return a.Kind == kind && a.Type == protocol.TypeMessage }
}

// TestActivityHops: on A - B - C with a two-hop budget, B passes A's
// message on and C, receiving it with one hop left, does not.
func TestActivityHops(t *testing.T) {
	log := &activityLog{got: map[string][]Activity{}}
	net := memory.NewNetwork()
	ts := map[string]transport.Transport{}
	for _, name := range []string{"A", "B", "C"} {
		ts[name] = net.Endpoint(name)
	}
	nodes := newTestNodesWith(t, ts, func(c *Config) {
		c.Activity = log.record(c.Nickname)
		if c.Nickname == "A" {
			c.TTL = 2
		}
	})
	net.Connect("A", "B")
	net.Connect("B", "C")
	waitPeer(t, nodes["C"], nodes["A"].ID())
	if err := nodes["A"].SendPublic("hello"); err != nil {
		t.Fatal(err)
	}
	log.wait(t, "B", isMsg(ActivityReceived))
	if r := log.wait(t, "B", isMsg(ActivityRelayed)); r.TTL != 1 {
		t.Fatalf("B relayed with %d hops left, want 1", r.TTL)
	}
	log.wait(t, "C", isMsg(ActivityReceived))
	log.wait(t, "C", isMsg(ActivityHopLimit))
}

// TestActivityDuplicate: in a triangle each node gets every message twice;
// the second copy is reported as a duplicate.
func TestActivityDuplicate(t *testing.T) {
	log := &activityLog{got: map[string][]Activity{}}
	net := memory.NewNetwork()
	ts := map[string]transport.Transport{}
	for _, name := range []string{"A", "B", "C"} {
		ts[name] = net.Endpoint(name)
	}
	nodes := newTestNodesWith(t, ts, func(c *Config) { c.Activity = log.record(c.Nickname) })
	net.Connect("A", "B")
	net.Connect("B", "C")
	net.Connect("A", "C")
	waitPeer(t, nodes["C"], nodes["A"].ID())
	if err := nodes["A"].SendPublic("twice"); err != nil {
		t.Fatal(err)
	}
	log.wait(t, "C", isMsg(ActivityReceived))
	log.wait(t, "C", isMsg(ActivityDuplicate))
}

// TestActivityRejected: a frame that does not decode is reported as
// rejected, with a reason.
func TestActivityRejected(t *testing.T) {
	log := &activityLog{got: map[string][]Activity{}}
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A")},
		func(c *Config) { c.Activity = log.record(c.Nickname) })
	nodes["A"].receive(linkKey{}, []byte{0xff, 0x00, 0x01})
	r := log.wait(t, "A", func(a Activity) bool { return a.Kind == ActivityRejected })
	if r.Reason == "" {
		t.Fatal("no reason")
	}
}

// TestClearCarried: a node holding a message for late joiners drops it.
func TestClearCarried(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B")})
	net.Connect("A", "B")
	waitPeer(t, nodes["B"], nodes["A"].ID())
	if err := nodes["A"].SendPublic("keep me"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, nodes["B"], 5*time.Second, func(m PublicMessage) bool { return m.Text == "keep me" })
	if nodes["B"].Stats().SyncItems == 0 {
		t.Fatal("nothing held for late joiners")
	}
	nodes["B"].ClearCarried()
	if st := nodes["B"].Stats(); st.SyncItems != 0 || st.SyncBytes != 0 {
		t.Fatalf("after ClearCarried: %+v", st)
	}
}
