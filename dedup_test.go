package bitchat

import (
	"crypto/rand"
	"runtime"
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
)

func randID() (id [16]byte) {
	rand.Read(id[:])
	return
}

func TestDedupRemembersForItsWindow(t *testing.T) {
	d := newDedup(1000, 8*time.Hour) // one generation per hour
	t0 := time.Now()
	a, b := randID(), randID()
	if !d.add(a, t0) || d.add(a, t0) {
		t.Fatal("first add must be new, second a duplicate")
	}
	// Still known just before the window ends, across several generations.
	for h := 1; h <= 7; h++ {
		d.add(randID(), t0.Add(time.Duration(h)*time.Hour))
	}
	if d.add(a, t0.Add(7*time.Hour+59*time.Minute)) {
		t.Fatal("forgotten before its window ended")
	}
	// Forgotten after the window (plus at most one generation).
	if !d.add(b, t0.Add(9*time.Hour+time.Minute)) {
		t.Fatal("unrelated id reported as duplicate")
	}
	if !d.add(a, t0.Add(9*time.Hour+2*time.Minute)) {
		t.Fatal("still remembered long after its window")
	}
}

func TestDedupIsBounded(t *testing.T) {
	d := newDedup(1000, time.Hour)
	now := time.Now()
	for range 10_000 {
		d.add(randID(), now)
	}
	if n := d.len(); n > 1000 {
		t.Fatalf("holds %d ids, limit 1000", n)
	}
	last := randID()
	d.add(last, now)
	if d.add(last, now) {
		t.Fatal("the newest id must survive trimming")
	}
}

func TestDedupSnapshotRoundTrip(t *testing.T) {
	now := time.Now()
	d := newDedup(10_000, 24*time.Hour)
	var ids [][16]byte
	for i := range 500 {
		id := randID()
		ids = append(ids, id)
		d.add(id, now.Add(time.Duration(i)*time.Minute))
	}
	end := now.Add(500 * time.Minute)
	snap := d.snapshot(end)

	r := newDedup(10_000, 24*time.Hour)
	if err := r.restore(snap, end); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if r.add(id, end) {
			t.Fatal("an id was forgotten across snapshot/restore")
		}
	}
	// Restored much later, everything has expired.
	late := newDedup(10_000, 24*time.Hour)
	late.restore(snap, end.Add(48*time.Hour))
	if late.len() != 0 {
		t.Fatal("expired ids were restored")
	}
	if err := r.restore([]byte{9, 9}, end); err == nil {
		t.Fatal("garbage accepted")
	}
	if err := r.restore(snap[:len(snap)-3], end); err == nil {
		t.Fatal("truncated snapshot accepted")
	}
}

// Logged, not asserted (the race detector changes memory use).
func TestDedupMemoryFootprint(t *testing.T) {
	const n = 65536
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	ids := make([][16]byte, n)
	for i := range ids {
		ids[i] = randID()
	}
	now := time.Now()
	before := heap()
	d := newDedup(n, 26*time.Hour)
	for i, id := range ids {
		d.add(id, now.Add(time.Duration(i)*26*time.Hour/n))
	}
	used := heap() - before
	t.Logf("%d ids: %.2f MB, %d bytes per id", n, float64(used)/1e6, used/n)
	runtime.KeepAlive(ids)
	runtime.KeepAlive(d)
}

// An offline envelope recorded off the air must not be delivered a second
// time after the app restarts, if the app restored its replay state.
func TestReplayAfterRestartIsBlocked(t *testing.T) {
	alice, courier, bob, net := offlineTrio(t)
	contacts, _ := bob.ExportContacts()
	recorded, _ := sendOffline(t, alice, courier, bob, net, "only once, ever")
	frame := mustFrame(t, recorded)

	bob.receive(anyLinkOrFake(bob), frame) // delivered before the restart
	waitFor(t, bob, 5*time.Second, func(m PrivateMessage) bool { return m.Text == "only once, ever" })
	replay, err := bob.ExportReplayState()
	if err != nil {
		t.Fatal(err)
	}

	restart := func(withReplayState bool) *testNode {
		id, _ := identity.FromSeed(bob.Identity().Seed())
		raw := newRawLink()
		n, _ := New(Config{Identity: id, Nickname: "bob", Transports: []transport.Transport{raw}})
		n.ImportContacts(contacts)
		if withReplayState {
			if err := n.ImportReplayState(replay); err != nil {
				t.Fatal(err)
			}
		}
		tn := &testNode{Node: n, name: "bob-restarted", evs: make(chan Event, 100)}
		go func() {
			for ev := range n.Events() {
				tn.evs <- ev
			}
		}()
		n.Start()
		t.Cleanup(func() { n.Close() })
		raw.inject(frame) // the attacker replays the recorded envelope
		return tn
	}
	noEvent[PrivateMessage](t, restart(true), 500*time.Millisecond)
	// Without the saved state the replay goes through: that is the gap.
	waitFor(t, restart(false), 5*time.Second, func(m PrivateMessage) bool { return m.Text == "only once, ever" })
}
