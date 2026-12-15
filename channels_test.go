package bitchat

import (
	"bytes"
	"testing"
	"time"

	"ella.to/bitchat/geohash"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport/memory"
)

func TestChannels(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C")
	a, b, c := nodes["A"], nodes["B"], nodes["C"]
	net.Connect("A", "B")
	net.Connect("B", "C") // B relays without joining
	waitPeer(t, a, c.ID())
	waitPeer(t, c, a.ID()) // C needs A's key to verify signatures

	here := GeohashChannel(43.6532, -79.3832, geohash.Neighborhood)
	if err := c.JoinChannel("#General", here); err != nil {
		t.Fatal(err)
	}
	a.SendChannel("general", "hi general")
	a.SendChannel(here, "anyone nearby?")
	a.SendChannel("other", "not for c")

	m := waitFor(t, c, 5*time.Second, func(m ChannelMessage) bool { return m.Channel == "general" })
	if m.Text != "hi general" || !m.Verified || m.From != a.ID() {
		t.Fatalf("bad channel message %+v", m)
	}
	waitFor(t, c, 5*time.Second, func(m ChannelMessage) bool { return m.Channel == here })
	noEvent[ChannelMessage](t, b, 300*time.Millisecond)
	noEvent[ChannelMessage](t, c, 300*time.Millisecond) // "other" was not joined

	if err := a.SendChannel("geo:not-a-hash!", "x"); err == nil {
		t.Fatal("invalid geohash channel accepted")
	}
	if got := NearbyChannels(43.6532, -79.3832, geohash.City); len(got) != 9 {
		t.Fatalf("nearby channels: %v", got)
	}
}

// A file posted to a channel reaches who joined it, over a node that did
// not, whole and signed; who comes later gets it from the mesh.
func TestChannelFile(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C", "D")
	a, b, c, d := nodes["A"], nodes["B"], nodes["C"], nodes["D"]
	net.Connect("A", "B")
	net.Connect("B", "C")
	waitPeer(t, a, c.ID())
	waitPeer(t, c, a.ID())
	for _, n := range []*testNode{c, d} {
		if err := n.JoinChannel("news"); err != nil {
			t.Fatal(err)
		}
	}
	data := make([]byte, 150_000) // many pieces
	for i := range data {
		data[i] = byte(i * i >> 3)
	}
	f := protocol.File{ID: "photo-1", Name: "a.jpg", MIME: "image/jpeg", Content: data, Meta: []byte{1, 2, 3}}
	if err := a.SendChannelFileOf("#News", f); err != nil {
		t.Fatal(err)
	}
	whole := func(e ChannelFileReceived) bool {
		return e.Channel == "news" && e.Verified && e.From == a.ID() && e.File.ID == f.ID && e.File.Name == f.Name &&
			e.File.MIME == f.MIME && bytes.Equal(e.File.Content, data) && bytes.Equal(e.File.Meta, f.Meta)
	}
	if e := waitFor(t, c, 10*time.Second, func(ChannelFileReceived) bool { return true }); !whole(e) {
		t.Fatalf("arrived as %s %q %d bytes", e.Channel, e.File.Name, len(e.File.Content))
	}
	noEvent[ChannelFileReceived](t, b, 300*time.Millisecond) // did not join

	net.Connect("C", "D") // came later
	if e := waitFor(t, d, 20*time.Second, func(ChannelFileReceived) bool { return true }); !whole(e) {
		t.Fatal("the late one got something else")
	}

	if _, err := a.SendChannelFile("news", "big", "", make([]byte, protocol.MaxFileSize+1)); err == nil {
		t.Fatal("a file that is too large went out")
	}
}
