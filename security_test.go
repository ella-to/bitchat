package bitchat

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// rawLink is a transport driven by the test: it captures every frame the
// node sends and lets the test inject arbitrary frames, like an attacker
// sitting on a link.
type rawLink struct {
	h   transport.Handler
	out chan []byte
}

func newRawLink() *rawLink { return &rawLink{out: make(chan []byte, 4096)} }

func (r *rawLink) Name() string { return "raw" }
func (r *rawLink) Start(h transport.Handler) error {
	r.h = h
	h.LinkUp(r, "attacker", transport.LinkInfo{})
	return nil
}
func (r *rawLink) Send(_ transport.LinkID, f []byte) error {
	select {
	case r.out <- append([]byte(nil), f...):
	default:
	}
	return nil
}
func (r *rawLink) Close() error    { return nil }
func (r *rawLink) inject(f []byte) { r.h.Frame(r, "attacker", f) }
func (r *rawLink) key() linkKey    { return linkKey{t: r, id: "attacker"} }
func mustFrame(t *testing.T, p *protocol.Packet) []byte {
	t.Helper()
	f, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// nextPacket returns the next packet of type typ the node sends on the raw
// link, reassembling fragments.
func (r *rawLink) nextPacket(t *testing.T, typ protocol.MessageType, d time.Duration) *protocol.Packet {
	t.Helper()
	re := protocol.NewReassembler()
	deadline := time.After(d)
	for {
		select {
		case f := <-r.out:
			p, err := protocol.Decode(f)
			if err != nil {
				continue
			}
			if p.Type == protocol.TypeFragment {
				fr, err := protocol.DecodeFragment(p.Payload)
				if err != nil {
					continue
				}
				full, done := re.Add(p.Sender, fr)
				if !done {
					continue
				}
				if p, err = protocol.Decode(full); err != nil {
					continue
				}
			}
			if p.Type == typ {
				return p
			}
		case <-deadline:
			t.Fatalf("node never sent a %v packet", typ)
			return nil
		}
	}
}

func soloNode(t *testing.T, name string, opts ...func(*Config)) (*testNode, *rawLink) {
	t.Helper()
	raw := newRawLink()
	nodes := newTestNodesWith(t, map[string]transport.Transport{name: raw}, opts...)
	return nodes[name], raw
}

// A private message to a peer known only by its ID must never be handed to
// whoever answers the handshake: the ID is the hash of the peer's keys, so
// the responder has to prove exactly that identity.
func TestHandshakeWithWrongIdentityIsRejected(t *testing.T) {
	a, raw := soloNode(t, "A")
	victim, _ := identity.Generate() // the peer A wants to reach (not present)
	mallory, _ := identity.Generate()
	target := victim.PeerID()

	if _, err := a.SendPrivate(target, "for the victim only"); err != nil {
		t.Fatal(err)
	}
	m1 := raw.nextPacket(t, protocol.TypeNoiseHandshake, 5*time.Second)
	hm, err := protocol.DecodeHandshakeMessage(m1.Payload)
	if err != nil || hm.Step != 1 {
		t.Fatalf("expected handshake message 1: %v", err)
	}

	// Mallory answers for the victim's address with her own identity.
	hs := noise.NewResponder(mallory, prologue(m1.Sender, target))
	if _, err := hs.ReadMessage(hm.Data); err != nil {
		t.Fatal(err)
	}
	m2, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	reply := &protocol.Packet{
		Type: protocol.TypeNoiseHandshake, TTL: protocol.MaxTTL, Timestamp: nowMillis(),
		Sender: target, Recipient: &m1.Sender,
		Payload: (&protocol.HandshakeMessage{Step: 2, Data: m2}).Encode(),
	}
	raw.inject(mustFrame(t, reply))
	time.Sleep(300 * time.Millisecond)

	a.mu.Lock()
	_, aliased := a.aliases[target]
	_, session := a.sessions[mallory.PeerID()]
	a.mu.Unlock()
	if aliased || session {
		t.Fatalf("A accepted Mallory as the victim (alias=%v session=%v): its queued private message would go to her", aliased, session)
	}
}

// Only a group's creator may change it. Anyone else who can reach a member
// (even a stranger, through a courier envelope) must not be able to replace
// the roster and key of an existing group.
func TestGroupCannotBeTakenOver(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())
	gid, err := a.CreateGroup("crew", b.ID())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })

	evil := PeerID{6, 6, 6, 6, 6, 6, 6, 6}
	takeover := &protocol.GroupState{ID: gid, Name: "pwned", Creator: evil, Epoch: 99, Members: []PeerID{evil, b.ID()}}
	data, _ := (&protocol.GroupKeyMessage{State: takeover, Key: bytes.Repeat([]byte{7}, 32)}).Encode()
	b.handleGroupKey(evil, protocol.NoiseGroupUpdate, data)

	g := b.Groups()
	if len(g) != 1 || g[0].Creator != a.ID() || g[0].Epoch != 1 || g[0].Name != "crew" {
		t.Fatalf("group was taken over by a non-creator: %+v", g)
	}

	kick := &protocol.GroupState{ID: gid, Name: "crew", Creator: evil, Epoch: 100, Members: []PeerID{evil}}
	data, _ = (&protocol.GroupKeyMessage{State: kick}).Encode()
	b.handleGroupKey(evil, protocol.NoiseGroupUpdate, data)
	if len(b.Groups()) != 1 {
		t.Fatal("a non-creator removed a member from the group")
	}
}

// Re-encoding a signed broadcast (extra padding, different compression)
// keeps the signature valid but changes the frame bytes. It must still be
// recognised as the same message.
func TestReencodedBroadcastIsNotDeliveredTwice(t *testing.T) {
	b, raw := soloNode(t, "B")
	alice, _ := identity.Generate()
	if _, err := b.AddPeer(alice.Public(), "alice"); err != nil {
		t.Fatal(err)
	}
	pkt := &protocol.Packet{Type: protocol.TypeMessage, TTL: protocol.MaxTTL, Timestamp: nowMillis(), Sender: alice.PeerID(), Payload: []byte("only once")}
	if err := alice.SignPacket(pkt); err != nil {
		t.Fatal(err)
	}
	f1 := mustFrame(t, pkt)
	f2 := append(append([]byte(nil), f1...), bytes.Repeat([]byte{9}, 9)...) // valid extra padding
	if protocol.FrameID(f1) == protocol.FrameID(f2) {
		t.Fatal("test needs two distinct encodings")
	}
	raw.inject(f1)
	raw.inject(f2)

	m := waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return m.Text == "only once" })
	if !m.Verified {
		t.Fatal("message should verify")
	}
	noEvent[PublicMessage](t, b, 400*time.Millisecond)
}

// The timestamp of an end-to-end encrypted message is shown to the user,
// so a relay must not be able to change it.
func TestEncryptedTimestampCannotBeChanged(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())
	a.Connect(b.ID())
	waitFor(t, b, 10*time.Second, func(e SessionEstablished) bool { return e.PeerID == a.ID() })
	waitUntil(t, 5*time.Second, func() bool { p, _ := a.Peer(b.ID()); return p.HasSession })

	pm, _ := (&protocol.PrivateMessage{ID: "m1", Content: "noon"}).Encode()
	a.mu.Lock()
	outs, err := a.encryptedFramesLocked(b.ID(), a.sessions[b.ID()].sess, protocol.NoisePrivateMessage, pm, "")
	a.mu.Unlock()
	if err != nil || len(outs) == 0 {
		t.Fatalf("encrypt: %v", err)
	}
	pkt, err := protocol.Decode(outs[0].frame)
	if err != nil {
		t.Fatal(err)
	}
	pkt.Timestamp += 5 * 60 * 1000 // a relay shifts the message 5 minutes
	var ingress linkKey
	b.mu.Lock()
	for k := range b.links {
		ingress = k
	}
	b.mu.Unlock()
	b.receive(ingress, mustFrame(t, pkt))
	noEvent[PrivateMessage](t, b, 500*time.Millisecond)
}

// A signed "leave" recorded earlier must not log a peer out again after it
// came back.
func TestOldLeaveIsIgnored(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())

	old := &protocol.Packet{Type: protocol.TypeLeave, TTL: protocol.MaxTTL, Timestamp: nowMillis() - 60_000, Sender: b.ID()}
	if err := b.Identity().SignPacket(old); err != nil {
		t.Fatal(err)
	}
	var ingress linkKey
	a.mu.Lock()
	for k := range a.links {
		ingress = k
	}
	a.mu.Unlock()
	a.receive(ingress, mustFrame(t, old))
	time.Sleep(200 * time.Millisecond)
	if p, _ := a.Peer(b.ID()); !p.Online {
		t.Fatal("a replayed leave (older than B's latest announce) logged B out")
	}
}

// Unsigned presence packets (privacy mode) must not be able to rewrite what
// we know about a peer that proved its identity.
func TestAnonymousPresenceCannotOverrideKnownPeer(t *testing.T) {
	net := memory.NewNetwork()
	evilLink := newRawLink()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())
	if err := a.AddTransport(evilLink); err != nil {
		t.Fatal(err)
	}

	payload, _ := (&protocol.AnnounceV2{Epoch: 1, Capabilities: protocol.CapRelay, Neighbors: []PeerID{{1}}}).Encode()
	spoof := &protocol.Packet{Type: protocol.TypeAnnounceV2, TTL: protocol.MaxTTL, Timestamp: nowMillis(), Sender: b.ID(), Payload: payload}
	evilLink.inject(mustFrame(t, spoof))
	time.Sleep(200 * time.Millisecond)

	a.mu.Lock()
	p := a.peers[b.ID()]
	hijacked := p.direct != nil && *p.direct == evilLink.key()
	caps := p.caps
	a.mu.Unlock()
	if hijacked || caps&protocol.CapRelay != 0 {
		t.Fatalf("unsigned presence rewrote a known peer (route hijacked=%v caps=%d)", hijacked, caps)
	}
}

// A peer ID is the hash of its keys, so the keys behind an ID can never
// legitimately change, pinned or not.
func TestKeysBehindAnIDNeverChange(t *testing.T) {
	a, _ := soloNode(t, "A")
	x, _ := identity.Generate()
	y, _ := identity.Generate()
	a.mu.Lock()
	a.peers[x.PeerID()] = &peer{id: x.PeerID(), pub: x.Public()}
	conflict := a.keyConflictLocked(x.PeerID(), y.Public())
	same := a.keyConflictLocked(x.PeerID(), x.Public())
	a.mu.Unlock()
	if !conflict || same {
		t.Fatalf("different keys for a known ID must conflict (conflict=%v same=%v)", conflict, same)
	}
}

// With PrivacyAnswerStrangers a node may still open a session with an
// anonymous privacy-mode address, and learns who is behind it only through
// the handshake. By default the privacy-mode node stays silent.
func TestHandshakeToAnonymousAddress(t *testing.T) {
	for _, open := range []bool{true, false} {
		net := memory.NewNetwork()
		nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B")},
			func(c *Config) {
				c.Privacy = c.Nickname == "A"
				c.PrivacyAnswerStrangers = open
			})
		a, b := nodes["A"], nodes["B"]
		net.Connect("A", "B")

		anon := a.Address()
		waitUntil(t, 10*time.Second, func() bool { p, ok := b.Peer(anon); return ok && p.Anonymous && p.Online })
		if err := b.Connect(anon); err != nil {
			t.Fatal(err)
		}
		if !open {
			noEvent[SessionEstablished](t, b, 1500*time.Millisecond)
			if _, known := b.Peer(a.ID()); known {
				t.Fatal("a stranger learned the identity of a privacy-mode node")
			}
			continue
		}
		e := waitFor(t, b, 10*time.Second, func(e SessionEstablished) bool { return true })
		if e.PeerID != a.ID() || e.Fingerprint != a.Fingerprint() {
			t.Fatalf("session is with %s, want A's identity", e.PeerID)
		}
		if _, err := b.SendPrivate(a.ID(), "found you"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, a, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "found you" && m.From == b.ID() })
	}
}

// With RejectUnsigned, a message nobody signed is dropped instead of being
// shown under whatever sender name it claims.
func TestRejectUnsigned(t *testing.T) {
	b, raw := soloNode(t, "B", func(c *Config) { c.RejectUnsigned = true })
	alice, _ := identity.Generate()
	b.AddPeer(alice.Public(), "alice")

	forged := &protocol.Packet{Type: protocol.TypeMessage, TTL: protocol.MaxTTL, Timestamp: nowMillis(), Sender: alice.PeerID(), Payload: []byte("alice never said this")}
	raw.inject(mustFrame(t, forged))
	noEvent[PublicMessage](t, b, 300*time.Millisecond)

	genuine := &protocol.Packet{Type: protocol.TypeMessage, TTL: protocol.MaxTTL, Timestamp: nowMillis(), Sender: alice.PeerID(), Payload: []byte("alice said this")}
	alice.SignPacket(genuine)
	raw.inject(mustFrame(t, genuine))
	m := waitFor(t, b, 5*time.Second, func(m PublicMessage) bool { return true })
	if m.Text != "alice said this" || !m.Verified {
		t.Fatalf("got %+v", m)
	}
}

// A removed member keeps the old group key. It must stop working once
// messages sent before the rotation can no longer arrive.
func TestOldGroupKeyExpires(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())
	waitPeer(t, b, a.ID())
	gid, _ := a.CreateGroup("crew", b.ID())
	waitFor(t, b, 10*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })
	if err := a.RotateGroupKey(gid); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e GroupUpdated) bool { return e.Group.Epoch == 2 })

	// Make A send with the previous epoch's key, as an ex-member could.
	a.mu.Lock()
	ga := a.groups[gid]
	cur, curEpoch := ga.key, ga.state.Epoch
	ga.key, ga.state.Epoch = ga.prevKey, ga.prevEpoch
	a.mu.Unlock()
	a.SendGroup(gid, "sent just before the rotation")
	waitFor(t, b, 5*time.Second, func(m GroupMessage) bool { return m.Text == "sent just before the rotation" })

	b.mu.Lock()
	b.groups[gid].prevUntil = time.Now().Add(-time.Second) // the grace period is over
	b.mu.Unlock()
	a.SendGroup(gid, "old key, too late")
	noEvent[GroupMessage](t, b, 400*time.Millisecond)

	a.mu.Lock()
	ga.key, ga.state.Epoch = cur, curEpoch
	a.mu.Unlock()
	a.SendGroup(gid, "current key")
	waitFor(t, b, 5*time.Second, func(m GroupMessage) bool { return m.Text == "current key" })
}

// Pinning a full fingerprint turns the 8-byte peer ID from "whoever hashes
// to these 64 bits" into one exact key pair.
func TestPinFingerprint(t *testing.T) {
	a, _ := soloNode(t, "A")
	genuine, _ := identity.Generate()
	impostor, _ := identity.Generate()

	id, err := a.PinFingerprint(genuine.Public().FingerprintHex())
	if err != nil || id != genuine.PeerID() {
		t.Fatalf("pin: %v", err)
	}
	a.mu.Lock()
	rejects := a.keyConflictLocked(id, impostor.Public()) // same short ID, other keys
	accepts := !a.keyConflictLocked(id, genuine.Public())
	a.mu.Unlock()
	if !rejects || !accepts {
		t.Fatalf("pinned fingerprint not enforced (rejects impostor=%v, accepts genuine=%v)", rejects, accepts)
	}
	if _, err := a.PinFingerprint("abcd"); err == nil {
		t.Fatal("short fingerprint accepted")
	}
	// A fingerprint that contradicts keys we already hold is refused.
	other, _ := identity.Generate()
	a.AddPeer(other.Public(), "other")
	wrong := other.Public().Fingerprint()
	wrong[31] ^= 1
	if _, err := a.PinFingerprint(hex.EncodeToString(wrong[:])); err == nil {
		t.Fatal("fingerprint contradicting known keys accepted")
	}
}
