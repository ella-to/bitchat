package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

func TestCourierDeliversToReturningPeer(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"A": net.Endpoint("A"), "B": net.Endpoint("B"), "C": net.Endpoint("C"),
	}, func(c *Config) {
		c.AnnounceInterval = time.Second
		c.PeerTimeout = 3 * time.Second
		c.Courier = c.Nickname == "B"
	})
	a, b, c := nodes["A"], nodes["B"], nodes["C"]
	net.Connect("A", "B")
	net.Connect("B", "C")
	waitPeer(t, a, c.ID())
	waitPeer(t, a, b.ID())
	if p, _ := a.Peer(b.ID()); p.Capabilities&protocol.CapCourier == 0 {
		t.Fatal("B does not advertise the courier capability")
	}

	// C goes away; wait until A and B consider it offline.
	net.Disconnect("B", "C")
	waitFor(t, a, 10*time.Second, func(e PeerLeft) bool { return e.PeerID == c.ID() })
	waitFor(t, b, 10*time.Second, func(e PeerLeft) bool { return e.PeerID == c.ID() })

	id, err := a.SendPrivate(c.ID(), "while you were away")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if n, _ := b.couriers.stats(); n != 1 {
		t.Fatalf("courier stores %d envelopes, want 1", n)
	}

	// C returns: B delivers on C's next announce.
	net.Connect("B", "C")
	m := waitFor(t, c, 15*time.Second, func(m PrivateMessage) bool { return m.Text == "while you were away" })
	if !m.ViaCourier || m.ID != id || m.From != a.ID() {
		t.Fatalf("bad courier delivery: %+v", m)
	}
	// Deduplicated: no second copy even though B retries.
	time.Sleep(2 * time.Second)
	for {
		select {
		case ev := <-c.evs:
			if pm, ok := ev.(PrivateMessage); ok && pm.ID == id {
				t.Fatal("courier message delivered twice")
			}
		default:
			return
		}
	}
}

func TestCourierRejectsForgedEnvelope(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B")},
		func(c *Config) { c.Courier = true })
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())

	// A seals an envelope for an offline identity (B's keys stand in).
	victim := b.ID()
	a.mu.Lock()
	a.peers[victim] = &peer{id: victim, pub: b.Identity().Public()}
	pm, _ := (&protocol.PrivateMessage{ID: "m1", Content: "x"}).Encode()
	outs, err := a.courierDepositLocked(victim, protocol.NoisePrivateMessage, pm)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	r := protocol.NewReassembler()
	var frame []byte
	for _, o := range outs {
		fp, _ := protocol.Decode(o.frame)
		f, _ := protocol.DecodeFragment(fp.Payload)
		if full, done := r.Add(fp.Sender, f); done {
			frame = full
		}
	}
	pkt, err := protocol.Decode(frame)
	if err != nil {
		t.Fatal(err)
	}

	other := PeerID{1, 2, 3, 4, 5, 6, 7, 8}
	tampered := *pkt
	tampered.Recipient = &other // store-for-other path
	tampered.Payload = append([]byte(nil), pkt.Payload...)
	tampered.Payload[len(tampered.Payload)-1] ^= 1
	b.handleDeposit(&tampered, frame, false)
	if n, _ := b.couriers.stats(); n != 0 {
		t.Fatal("courier stored a tampered envelope")
	}

	// The genuine envelope opens for its recipient.
	b.handleDeposit(pkt, frame, false)
	m := waitFor(t, b, 2*time.Second, func(m PrivateMessage) bool { return true })
	if m.Text != "x" || !m.ViaCourier || m.From != a.ID() {
		t.Fatalf("bad envelope open: %+v", m)
	}
}
