package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport/memory"
)

func noEvent[T Event](t *testing.T, tn *testNode, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case ev := <-tn.evs:
			if e, ok := ev.(T); ok {
				t.Fatalf("%s: unexpected %T: %+v", tn.name, e, e)
			}
		case <-deadline:
			return
		}
	}
}

func TestGroupLifecycle(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C", "D")
	a, b, c, d := nodes["A"], nodes["B"], nodes["C"], nodes["D"]
	net.Connect("A", "B")
	net.Connect("B", "C")
	net.Connect("C", "D") // D relays but is not a member
	waitPeer(t, a, c.ID())

	gid, err := a.CreateGroup("crew", b.ID(), c.ID())
	if err != nil {
		t.Fatal(err)
	}
	for _, tn := range []*testNode{b, c} {
		j := waitFor(t, tn, 10*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })
		if j.Group.Name != "crew" || len(j.Group.Members) != 3 || j.Group.Creator != a.ID() {
			t.Fatalf("bad invite: %+v", j.Group)
		}
	}

	a.SendGroup(gid, "hello crew")
	for _, tn := range []*testNode{b, c} {
		m := waitFor(t, tn, 5*time.Second, func(m GroupMessage) bool { return m.Text == "hello crew" })
		if !m.Verified || m.From != a.ID() || m.GroupID != gid {
			t.Fatalf("bad group message: %+v", m)
		}
	}
	noEvent[GroupMessage](t, d, 500*time.Millisecond)

	// Members can talk too.
	c.SendGroup(gid, "from c")
	waitFor(t, a, 5*time.Second, func(m GroupMessage) bool { return m.Text == "from c" && m.From == c.ID() })

	// Only the creator can change the roster.
	if err := b.RemoveGroupMembers(gid, c.ID()); err == nil {
		t.Fatal("non-creator changed the group")
	}

	// Remove C: key rotates, C is told, and can no longer read.
	if err := a.RemoveGroupMembers(gid, c.ID()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, c, 10*time.Second, func(e GroupRemoved) bool { return e.GroupID == gid })
	u := waitFor(t, b, 10*time.Second, func(e GroupUpdated) bool { return e.Group.ID == gid })
	if u.Group.Epoch != 2 || len(u.Group.Members) != 2 {
		t.Fatalf("bad update: %+v", u.Group)
	}
	a.SendGroup(gid, "without c")
	waitFor(t, b, 5*time.Second, func(m GroupMessage) bool { return m.Text == "without c" })
	noEvent[GroupMessage](t, c, 500*time.Millisecond)

	// Export / import keeps the group.
	blob, _ := b.ExportGroups()
	b.LeaveGroup(gid)
	if len(b.Groups()) != 0 {
		t.Fatal("leave failed")
	}
	if err := b.ImportGroups(blob); err != nil || len(b.Groups()) != 1 {
		t.Fatal("import failed")
	}
}

func TestGroupUpdateFromNonCreatorIgnored(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	gid := GroupID{1}
	st := &protocol.GroupState{ID: gid, Name: "fake", Creator: a.ID(), Epoch: 5, Members: []PeerID{a.ID(), b.ID()}}
	data, _ := (&protocol.GroupKeyMessage{State: st, Key: make([]byte, 32)}).Encode()
	// Claims A is the creator but arrives from someone else.
	b.handleGroupKey(PeerID{7}, protocol.NoiseGroupUpdate, data)
	if len(b.Groups()) != 0 {
		t.Fatal("accepted roster from non-creator")
	}
}
