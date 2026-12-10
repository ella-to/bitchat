package bitchat

import (
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// offlineTrio is alice - courier - bob, where alice and bob have talked
// before (so they could exchange keys for offline messages).
func offlineTrio(t *testing.T, opts ...func(*Config)) (alice, courier, bob *testNode, net *memory.Network) {
	t.Helper()
	net = memory.NewNetwork()
	all := append([]func(*Config){func(c *Config) {
		c.AnnounceInterval = time.Second
		c.PeerTimeout = 3 * time.Second
		c.Courier = c.Nickname == "courier"
	}}, opts...)
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"alice": net.Endpoint("alice"), "courier": net.Endpoint("courier"), "bob": net.Endpoint("bob"),
	}, all...)
	alice, courier, bob = nodes["alice"], nodes["courier"], nodes["bob"]
	net.Connect("alice", "courier")
	net.Connect("courier", "bob")
	waitPeer(t, alice, bob.ID())
	waitPeer(t, bob, alice.ID())
	if _, err := alice.SendPrivate(bob.ID(), "hello while online"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, bob, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "hello while online" })
	waitFor(t, alice, 10*time.Second, func(e Delivered) bool { return true })
	// Both directions have exchanged and acknowledged their offline keys.
	ready := func(n *testNode, peer PeerID) bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		c := n.contacts[peer]
		return c != nil && c.offSend != nil && c.offAcked
	}
	waitUntil(t, 10*time.Second, func() bool { return ready(alice, bob.ID()) && ready(bob, alice.ID()) })
	return
}

// storedEnvelope returns the single envelope the courier holds for rcpt.
func storedEnvelope(t *testing.T, courier *testNode, rcpt PeerID) *protocol.Packet {
	t.Helper()
	courier.couriers.mu.Lock()
	defer courier.couriers.mu.Unlock()
	items := courier.couriers.byRcpt[rcpt]
	if len(items) != 1 {
		t.Fatalf("courier holds %d envelopes for the recipient, want 1", len(items))
	}
	pkt, err := protocol.Decode(items[0].frame)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

// Someone who recorded an offline message and later obtains the recipient's
// long-term identity key must not be able to read it.
func TestOfflineMessageNotReadableWithIdentityKeyAlone(t *testing.T) {
	alice, courier, bob, net := offlineTrio(t)

	net.Disconnect("courier", "bob")
	waitFor(t, alice, 10*time.Second, func(e PeerLeft) bool { return e.PeerID == bob.ID() })
	if _, err := alice.SendPrivate(bob.ID(), "burn after reading"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, func() bool { n, _ := courier.couriers.stats(); return n == 1 })
	recorded := storedEnvelope(t, courier, bob.ID())

	// Later the attacker steals bob's identity seed (nothing else).
	stolen, _ := identity.FromSeed(bob.Identity().Seed())
	if recorded.Payload[0] == protocol.CourierDeposit {
		env, err := protocol.DecodeCourierEnvelope(recorded.Payload)
		if err != nil {
			t.Fatal(err)
		}
		ss, _ := stolen.Decapsulate(env.KEMCiphertext)
		aead, _ := chacha20poly1305.New(courierKey(ss, env, recorded.Sender, *recorded.Recipient))
		if pt, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), env.Ciphertext, courierAD(env)); err == nil {
			t.Fatalf("recorded offline message decrypted with the identity key alone: %q", pt[1:])
		}
	}
}

// sendOffline disconnects bob, has alice message him and returns the
// envelope the courier stored.
func sendOffline(t *testing.T, alice, courier, bob *testNode, net *memory.Network, text string) (*protocol.Packet, string) {
	t.Helper()
	net.Disconnect("courier", "bob")
	waitFor(t, alice, 10*time.Second, func(e PeerLeft) bool { return e.PeerID == bob.ID() })
	id, err := alice.SendPrivate(bob.ID(), text)
	if err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 5*time.Second, func() bool { n, _ := courier.couriers.stats(); return n == 1 })
	return storedEnvelope(t, courier, bob.ID()), id
}

// canStillDecrypt reports whether n's current state can produce the key for
// a sealed envelope from sender.
func canStillDecrypt(n *testNode, sender PeerID, pkt *protocol.Packet) bool {
	env, err := protocol.DecodeSealedEnvelope(pkt.Payload)
	if err != nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	c := n.contacts[sender]
	if c == nil {
		return false
	}
	for _, ch := range c.offRecv {
		if ch.gen == env.Generation {
			_, ok := ch.keyAt(env.Epoch)
			return ok
		}
	}
	return false
}

// The whole point: an offline message travels under the hourly-ratcheted
// offline key, is delivered, and after the retention window nothing on the
// recipient's device can decrypt the recorded envelope any more.
func TestOfflineMessageIsForwardSecret(t *testing.T) {
	alice, courier, bob, net := offlineTrio(t)
	recorded, id := sendOffline(t, alice, courier, bob, net, "meet at the old bridge")

	if recorded.Payload[0] != protocol.CourierSealed {
		t.Fatalf("offline message used envelope kind %#x, want the forward-secret kind", recorded.Payload[0])
	}
	if len(recorded.Signature) != 0 || len(recorded.Payload) > 400 {
		t.Fatalf("sealed envelope should be small and unsigned (payload %d bytes, signature %d)", len(recorded.Payload), len(recorded.Signature))
	}

	net.Connect("courier", "bob") // bob comes back
	m := waitFor(t, bob, 15*time.Second, func(m PrivateMessage) bool { return m.Text == "meet at the old bridge" })
	if !m.ViaCourier || m.ID != id || m.From != alice.ID() {
		t.Fatalf("bad delivery: %+v", m)
	}

	if !canStillDecrypt(bob, alice.ID(), recorded) {
		t.Fatal("sanity: within the window the key should still be derivable")
	}
	// 27 hours later, even with everything on bob's device...
	bob.mu.Lock()
	bob.advanceOfflineLocked(time.Now().Add(27 * time.Hour))
	bob.mu.Unlock()
	if canStillDecrypt(bob, alice.ID(), recorded) {
		t.Fatal("the recorded envelope is still decryptable after the retention window")
	}
	// ...and on alice's: she only ever keeps the current hour.
	alice.mu.Lock()
	alice.advanceOfflineLocked(time.Now().Add(2 * time.Hour))
	send := alice.contacts[bob.ID()].offSend
	env, _ := protocol.DecodeSealedEnvelope(recorded.Payload)
	_, senderCan := send.keyAt(env.Epoch)
	alice.mu.Unlock()
	if senderCan {
		t.Fatal("the sender can still derive the key two hours later")
	}
}

// The offline keys live in the contact export: a restarted app that
// restores it can read what arrived while it was closed.
func TestOfflineKeysSurviveRestart(t *testing.T) {
	alice, courier, bob, net := offlineTrio(t)
	saved, err := bob.ExportContacts()
	if err != nil {
		t.Fatal(err)
	}
	recorded, _ := sendOffline(t, alice, courier, bob, net, "read me after the restart")
	frame := mustFrame(t, recorded)

	restart := func(restore bool) *testNode {
		var contacts []byte
		if restore {
			contacts = saved
		}
		return reboot(t, bob, contacts, frame)
	}
	waitFor(t, restart(true), 5*time.Second, func(m PrivateMessage) bool { return m.Text == "read me after the restart" && m.ViaCourier })
	noEvent[PrivateMessage](t, restart(false), 500*time.Millisecond) // state lost: unreadable, by design
}

// reboot starts a fresh node with orig's identity, restores contacts (if
// any) and hands it a frame, as if a courier delivered it after a restart.
func reboot(t *testing.T, orig *testNode, contacts, frame []byte) *testNode {
	t.Helper()
	id, _ := identity.FromSeed(orig.Identity().Seed())
	raw := newRawLink()
	n, err := New(Config{Identity: id, Nickname: orig.name, Transports: []transport.Transport{raw}})
	if err != nil {
		t.Fatal(err)
	}
	if contacts != nil {
		if err := n.ImportContacts(contacts); err != nil {
			t.Fatal(err)
		}
	}
	tn := &testNode{Node: n, name: orig.name + "2", evs: make(chan Event, 100)}
	go func() {
		for ev := range n.Events() {
			tn.evs <- ev
		}
	}()
	n.Start()
	t.Cleanup(func() { n.Close() })
	raw.inject(frame)
	return tn
}

// An app that saves ExportContacts only when it sees ContactsChanged (what
// the guides tell it to do) must end up with the keys it needs after a
// restart.
func TestContactsChangedIsEnoughToSave(t *testing.T) {
	alice, courier, bob, net := offlineTrio(t)

	// saveOnEvents plays the app: export at every ContactsChanged.
	saveOnEvents := func(tn *testNode) (saved []byte, seen int) {
		handle := func(ev Event) {
			if _, ok := ev.(ContactsChanged); ok {
				b, err := tn.ExportContacts()
				if err != nil {
					t.Fatal(err)
				}
				saved, seen = b, seen+1
			}
		}
		for _, ev := range tn.backlog {
			handle(ev)
		}
		tn.backlog = nil
		for {
			select {
			case ev := <-tn.evs:
				handle(ev)
			case <-time.After(300 * time.Millisecond):
				return
			}
		}
	}
	saved, seen := saveOnEvents(bob)
	if seen == 0 {
		t.Fatal("bob exchanged offline keys but never got ContactsChanged")
	}
	if _, n := saveOnEvents(alice); n == 0 {
		t.Fatal("alice exchanged offline keys but never got ContactsChanged")
	}

	recorded, _ := sendOffline(t, alice, courier, bob, net, "saved just in time")
	waitFor(t, reboot(t, bob, saved, mustFrame(t, recorded)), 5*time.Second,
		func(m PrivateMessage) bool { return m.Text == "saved just in time" && m.ViaCourier })
}

// Each place that changes what ExportContacts returns announces it.
func TestContactsChangedEmitted(t *testing.T) {
	quiet := func(tn *testNode) {
		tn.backlog = nil
		for {
			select {
			case <-tn.evs:
			case <-time.After(200 * time.Millisecond):
				return
			}
		}
	}
	expect := func(tn *testNode, what string) {
		t.Helper()
		select {
		case ev := <-tn.evs:
			if _, ok := ev.(ContactsChanged); ok {
				return
			}
			t.Fatalf("%s: got %T, want ContactsChanged", what, ev)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: no ContactsChanged", what)
		}
	}

	alice, _, bob, _ := offlineTrio(t)
	quiet(bob)

	// A new offline key is issued (what a re-key does).
	bob.mu.Lock()
	bob.issueOfflineKeyLocked(alice.ID(), bob.contacts[alice.ID()], bob.sessions[alice.ID()].sess)
	bob.mu.Unlock()
	expect(bob, "issuing an offline key")

	// A peer's offline key arrives.
	quiet(bob)
	k := protocol.OfflineKey{Epoch: offlineEpochOf(time.Now()), Key: make([]byte, 32)}
	k.Generation[0] = 0xEE
	enc, err := k.Encode()
	if err != nil {
		t.Fatal(err)
	}
	bob.handleOfflineKey(alice.ID(), enc)
	expect(bob, "receiving an offline key")

	// Contacts added by hand.
	solo, _ := soloNode(t, "solo")
	quiet(solo)
	other, _ := identity.Generate()
	if _, err := solo.PinFingerprint(other.Public().FingerprintHex()); err != nil {
		t.Fatal(err)
	}
	expect(solo, "PinFingerprint")

	inv, err := alice.CreateInvite(0)
	if err != nil {
		t.Fatal(err)
	}
	quiet(solo)
	if _, err := solo.AcceptInvite(inv); err != nil {
		t.Fatal(err)
	}
	expect(solo, "AcceptInvite")
}

func TestSealedEnvelopeTamperingAndUnknownKey(t *testing.T) {
	alice, courier, bob, net := offlineTrio(t)
	recorded, _ := sendOffline(t, alice, courier, bob, net, "intact or nothing")
	link := anyLinkOrFake(bob)

	flip := func(mut func(*protocol.SealedEnvelope, *protocol.Packet)) []byte {
		p := *recorded
		env, _ := protocol.DecodeSealedEnvelope(recorded.Payload)
		mut(env, &p)
		p.Payload = env.Encode()
		return mustFrame(t, &p)
	}
	for name, f := range map[string][]byte{
		"ciphertext":   flip(func(e *protocol.SealedEnvelope, _ *protocol.Packet) { e.Ciphertext[0] ^= 1 }),
		"expiry":       flip(func(e *protocol.SealedEnvelope, _ *protocol.Packet) { e.Expiry += 1000 }),
		"timestamp":    flip(func(_ *protocol.SealedEnvelope, p *protocol.Packet) { p.Timestamp += 60_000 }),
		"unknown key":  flip(func(e *protocol.SealedEnvelope, _ *protocol.Packet) { e.Generation[0] ^= 1 }),
		"other sender": flip(func(_ *protocol.SealedEnvelope, p *protocol.Packet) { p.Sender = courier.ID() }),
	} {
		bob.receive(link, f)
		select {
		case ev := <-bob.evs:
			if m, ok := ev.(PrivateMessage); ok {
				t.Fatalf("envelope with modified %s was accepted: %+v", name, m)
			}
		case <-time.After(150 * time.Millisecond):
		}
	}
	// The untouched envelope is still accepted afterwards (forged copies
	// did not burn its ID), and only once.
	bob.receive(link, mustFrame(t, recorded))
	waitFor(t, bob, 5*time.Second, func(m PrivateMessage) bool { return m.Text == "intact or nothing" })
	again := *recorded
	bob.receive(link, append(mustFrame(t, &again), 3, 3, 3)) // re-encoded replay
	noEvent[PrivateMessage](t, bob, 300*time.Millisecond)
}

func anyLinkOrFake(n *testNode) linkKey {
	if k := anyLink(n); k.t != nil {
		return k
	}
	return newRawLink().key()
}

// With RequireOfflineForwardSecrecy a peer we never had a session with does
// not get an envelope sealed to its long-term key.
func TestRequireOfflineForwardSecrecy(t *testing.T) {
	for _, require := range []bool{false, true} {
		net := memory.NewNetwork()
		nodes := newTestNodesWith(t, map[string]transport.Transport{"alice": net.Endpoint("alice"), "courier": net.Endpoint("courier")},
			func(c *Config) {
				c.Courier = c.Nickname == "courier"
				c.RequireOfflineForwardSecrecy = require
			})
		alice, courier := nodes["alice"], nodes["courier"]
		net.Connect("alice", "courier")
		waitPeer(t, alice, courier.ID())

		stranger, _ := identity.Generate() // known only from a contact card; never met
		id, _ := alice.AddPeer(stranger.Public(), "stranger")
		alice.SendPrivate(id, "first contact")
		time.Sleep(700 * time.Millisecond)
		stored, _ := courier.couriers.stats()
		if require && stored != 0 {
			t.Fatal("a non-forward-secret envelope was sent although forward secrecy is required")
		}
		if !require && stored != 1 {
			t.Fatalf("expected the long-term-key fallback envelope, courier holds %d", stored)
		}
	}
}

// Keys may only arrive over a live session. An envelope carrying one (a
// replayed old one would roll the key back) is ignored.
func TestKeysAreNotAcceptedFromEnvelopes(t *testing.T) {
	alice, _, bob, _ := offlineTrio(t)
	bob.mu.Lock()
	before := bob.contacts[alice.ID()].offSend.gen
	bob.mu.Unlock()

	payload, _ := (&protocol.OfflineKey{Generation: [8]byte{9}, Epoch: offlineEpochOf(time.Now()), Key: make([]byte, 32)}).Encode()
	alice.mu.Lock()
	alice.cfg.RequireOfflineForwardSecrecy = false
	delete(alice.contacts, bob.ID()) // force the signed long-term-key envelope
	outs, err := alice.courierDepositLocked(bob.ID(), protocol.NoiseOfflineKey, payload)
	alice.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	re := protocol.NewReassembler()
	for _, o := range outs {
		p, _ := protocol.Decode(o.frame)
		f, _ := protocol.DecodeFragment(p.Payload)
		if full, done := re.Add(p.Sender, f); done {
			inner, _ := protocol.Decode(full)
			bob.handleDeposit(inner, full, false)
		}
	}
	bob.mu.Lock()
	after := bob.contacts[alice.ID()].offSend.gen
	bob.mu.Unlock()
	if before != after {
		t.Fatal("an offline key delivered in an envelope replaced the one from the live session")
	}
}

func TestOfflineChainRatchet(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	sender, receiver := newOffChain(seed, 1000), newOffChain(seed, 1000)
	if sender.gen != receiver.gen {
		t.Fatal("generation ids differ")
	}
	sender.advance(1030)        // sender: now
	receiver.advance(1030 - 26) // receiver: retention floor
	k, ok := receiver.keyAt(1030)
	if !ok || string(k) != string(sender.key) {
		t.Fatal("receiver cannot derive the sender's current key")
	}
	if _, ok := receiver.keyAt(1003); ok {
		t.Fatal("an erased hour is still derivable")
	}
	if _, ok := receiver.keyAt(1004 + maxOfflineSkip + 1); ok {
		t.Fatal("derived a key absurdly far in the future")
	}
	old := string(sender.key)
	sender.advance(1031)
	if string(sender.key) == old {
		t.Fatal("chain did not step")
	}
}

// The message carrying an offline key can be lost on the radio. It must be
// sent again (when the peer is next heard from) until it is acknowledged;
// otherwise that peer would silently fall back to envelopes without forward
// secrecy.
func TestOfflineKeyIsResentUntilAcknowledged(t *testing.T) {
	alice, _, bob, _ := offlineTrio(t)

	// Pretend bob's key never reached alice.
	alice.mu.Lock()
	alice.contacts[bob.ID()].offSend = nil
	alice.mu.Unlock()
	bob.mu.Lock()
	cb := bob.contacts[alice.ID()]
	cb.offAcked = false
	cb.offSentAt = time.Now().Add(-time.Minute)
	want := cb.offRecv[0].gen
	bob.mu.Unlock()

	// Any message from alice reminds bob that she is there.
	if _, err := alice.SendPrivate(bob.ID(), "are you there?"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, func() bool {
		alice.mu.Lock()
		defer alice.mu.Unlock()
		s := alice.contacts[bob.ID()].offSend
		return s != nil && s.gen == want
	})
	waitUntil(t, 10*time.Second, func() bool {
		bob.mu.Lock()
		defer bob.mu.Unlock()
		return bob.contacts[alice.ID()].offAcked
	})
}
