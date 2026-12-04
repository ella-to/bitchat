package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/geohash"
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
