package bitchat

import (
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// maybePacket is nextPacket without the failure: nil if the node sends no
// packet of that type in time.
func (r *rawLink) maybePacket(typ protocol.MessageType, d time.Duration) *protocol.Packet {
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
			return nil
		}
	}
}

func handshakePacket(t *testing.T, from, to PeerID, step uint8, msg []byte) []byte {
	t.Helper()
	return mustFrame(t, &protocol.Packet{
		Type: protocol.TypeNoiseHandshake, TTL: protocol.MaxTTL, Timestamp: nowMillis(),
		Sender: from, Recipient: &to,
		Payload: (&protocol.HandshakeMessage{Step: step, Data: msg}).Encode(),
	})
}

// A stranger must not be able to learn who is behind a privacy-mode address
// by simply starting a handshake with it.
func TestPrivacyIdentityNotRevealedToStranger(t *testing.T) {
	a, raw := soloNode(t, "A", func(c *Config) { c.Privacy = true })
	presence := raw.nextPacket(t, protocol.TypeAnnounceV2, 5*time.Second)
	addr := presence.Sender
	if addr == a.ID() {
		t.Fatal("privacy node announced its identity")
	}

	mallory, _ := identity.Generate()
	hs := noise.NewInitiator(mallory, prologue(mallory.PeerID(), addr))
	m1, _ := hs.WriteMessage(nil)
	raw.inject(handshakePacket(t, mallory.PeerID(), addr, 1, m1))

	reply := raw.maybePacket(protocol.TypeNoiseHandshake, time.Second)
	if reply == nil {
		return // no answer: nothing learned
	}
	hm, err := protocol.DecodeHandshakeMessage(reply.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hs.ReadMessage(hm.Data); err == nil && hs.RemoteIdentity().PeerID() == a.ID() {
		t.Fatalf("a stranger learned the identity behind address %s: %s", addr, a.Fingerprint())
	}
	t.Fatal("privacy node answered a stranger's handshake")
}

// Someone who knows a privacy-mode node's permanent ID must not be able to
// find out which rotating address it is using right now.
func TestPrivacyAddressNotLinkedByProbingIdentity(t *testing.T) {
	a, raw := soloNode(t, "A", func(c *Config) { c.Privacy = true })
	raw.nextPacket(t, protocol.TypeAnnounceV2, 5*time.Second)
	mallory, _ := identity.Generate()

	// Probe 1: a handshake addressed to the permanent ID.
	hs := noise.NewInitiator(mallory, prologue(mallory.PeerID(), a.ID()))
	m1, _ := hs.WriteMessage(nil)
	raw.inject(handshakePacket(t, mallory.PeerID(), a.ID(), 1, m1))
	if p := raw.maybePacket(protocol.TypeNoiseHandshake, 700*time.Millisecond); p != nil {
		t.Fatalf("handshake to the permanent ID was answered from rotating address %s", p.Sender)
	}

	// Probe 2: undecryptable "encrypted" traffic addressed to the permanent ID.
	id := a.ID()
	junk := &protocol.Packet{Type: protocol.TypeNoiseEncrypted, TTL: protocol.MaxTTL, Timestamp: nowMillis(),
		Sender: mallory.PeerID(), Recipient: &id, Payload: make([]byte, 64)}
	raw.inject(mustFrame(t, junk))
	if p := raw.maybePacket(protocol.TypeNoiseHandshake, 700*time.Millisecond); p != nil {
		t.Fatalf("junk sent to the permanent ID made the node start a handshake from rotating address %s", p.Sender)
	}
}

// privacyPair returns a privacy-mode node A and its contact B (B holds A's
// recognition secret), connected over an in-memory link.
func privacyPair(t *testing.T) (a, b *testNode, net *memory.Network) {
	t.Helper()
	net = memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B")},
		func(c *Config) { c.Privacy = c.Nickname == "A" })
	a, b = nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, a, b.ID())
	if err := a.Connect(b.ID()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e SessionEstablished) bool { return e.PeerID == a.ID() })
	waitUntil(t, 5*time.Second, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		c := b.contacts[a.ID()]
		return c != nil && c.in != nil
	})
	return a, b, net
}

func anyLink(n *testNode) linkKey {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k := range n.links {
		return k
	}
	return linkKey{}
}

// The contact proof in handshake message 1 is tied to that handshake's
// ephemeral key: copied into an attacker's own handshake it is worthless.
func TestHandshakeProofCannotBeReused(t *testing.T) {
	a, b, _ := privacyPair(t)

	// A genuine message 1 from contact B, as an eavesdropper would see it.
	b.mu.Lock()
	wire := b.addressOfLocked(a.ID())
	hs := noise.NewInitiator(b.Identity(), prologue(b.ID(), wire))
	ek, _ := hs.EphemeralKey()
	proof := b.handshakeProofLocked(a.ID(), ek, b.ID(), wire)
	b.mu.Unlock()
	if len(proof) != protocol.HandshakeProofSize {
		t.Fatal("contact has no proof to offer")
	}

	responding := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		s := a.sessions[b.ID()]
		return s != nil && s.hs != nil && !s.hs.Initiator()
	}

	// Mallory copies the proof into her own handshake (her ephemeral key).
	mallory, _ := identity.Generate()
	evil := noise.NewInitiator(mallory, prologue(b.ID(), wire))
	m1, _ := evil.WriteMessage(proof)
	a.receive(anyLink(a), handshakePacket(t, b.ID(), wire, 1, m1))
	time.Sleep(200 * time.Millisecond)
	if responding() {
		t.Fatal("A answered a handshake carrying a proof made for another ephemeral key")
	}

	// The genuine handshake is answered.
	m1, _ = hs.WriteMessage(proof)
	a.receive(anyLink(a), handshakePacket(t, b.ID(), wire, 1, m1))
	waitUntil(t, 3*time.Second, responding)
}

// A recorded presence packet re-sent with a fresh timestamp (to look
// current and pull the contact's route to the replayer) is not recognised.
func TestPresenceReplayIsNotRecognised(t *testing.T) {
	a, b, _ := privacyPair(t)
	evil := newRawLink()
	if err := b.AddTransport(evil); err != nil {
		t.Fatal(err)
	}

	// Build the packet A would send now, as captured off the air.
	pkt, err := a.buildAnnounceV2()
	if err != nil {
		t.Fatal(err)
	}
	replay := *pkt
	replay.Timestamp += 30_000 // "fresh" again later
	evil.inject(mustFrame(t, &replay))
	time.Sleep(200 * time.Millisecond)

	b.mu.Lock()
	p := b.peers[a.ID()]
	hijacked := p != nil && p.direct != nil && *p.direct == evil.key()
	_, anon := b.peers[a.Address()]
	b.mu.Unlock()
	if hijacked {
		t.Fatal("a replayed presence packet moved the contact's route to the replayer")
	}
	_ = anon // an unrecognised packet is at most an anonymous stranger
}

// Two privacy-mode nodes that never met pair with an invite: no identity
// goes on the air, neither answers strangers, and afterwards they recognise
// each other across address rotations.
func TestInvitePairsTwoPrivacyNodes(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B")},
		func(c *Config) {
			c.Privacy = true
			c.PrivacyEpoch = 2 * time.Second
		})
	a, b := nodes["A"], nodes["B"]

	inv, err := a.CreateInvite(0)
	if err != nil || len(inv) != protocol.InviteSize {
		t.Fatalf("invite: %v (%d bytes)", err, len(inv))
	}
	id, err := b.AcceptInvite(inv) // e.g. scanned from a QR code
	if err != nil || id != a.ID() {
		t.Fatalf("accept: %v", err)
	}

	net.Connect("A", "B") // they come into range: pairing completes by itself
	ea := waitFor(t, a, 15*time.Second, func(e SessionEstablished) bool { return true })
	eb := waitFor(t, b, 15*time.Second, func(e SessionEstablished) bool { return true })
	if ea.PeerID != b.ID() || eb.PeerID != a.ID() || eb.Fingerprint != a.Fingerprint() {
		t.Fatalf("paired with the wrong identities: %s / %s", ea.PeerID, eb.PeerID)
	}
	a.mu.Lock()
	left := len(a.invites)
	a.mu.Unlock()
	if left != 0 {
		t.Fatal("the invite was not consumed")
	}

	// Still reachable in both directions after both addresses rotated.
	a0, b0 := a.Address(), b.Address()
	waitUntil(t, 6*time.Second, func() bool { return a.Address() != a0 && b.Address() != b0 })
	waitUntil(t, 6*time.Second, func() bool {
		pa, _ := b.Peer(a.ID())
		pb, _ := a.Peer(b.ID())
		return pa.Online && pb.Online
	})
	if _, err := b.SendPrivate(a.ID(), "hello inviter"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, a, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "hello inviter" && m.From == b.ID() })
	if _, err := a.SendPrivate(b.ID(), "hello invitee"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(m PrivateMessage) bool { return m.Text == "hello invitee" && m.From == a.ID() })
}

// An invite pins the inviter's full fingerprint: someone else answering
// for that peer ID is refused.
func TestInviteRejectsWrongKeys(t *testing.T) {
	b, _ := soloNode(t, "B")
	genuine, _ := identity.Generate()
	impostor, _ := identity.Generate()
	fp := genuine.Public().Fingerprint()
	inv, _ := (&protocol.Invite{Secret: make([]byte, 32), Fingerprint: fp}).Encode()
	if _, err := b.AcceptInvite(inv); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	okGenuine := !b.keyConflictLocked(genuine.PeerID(), genuine.Public())
	// Same short ID, other keys: what a collision attack would present.
	rejectsImpostor := b.keyConflictLocked(genuine.PeerID(), impostor.Public())
	b.mu.Unlock()
	if !okGenuine || !rejectsImpostor {
		t.Fatalf("fingerprint pinning wrong (genuine ok=%v, impostor rejected=%v)", okGenuine, rejectsImpostor)
	}
	if _, err := b.AcceptInvite(inv[:10]); err == nil {
		t.Fatal("truncated invite accepted")
	}
}

// A privacy-mode node does not start a session with an address it cannot
// recognise: its identity would go to whoever answers there.
func TestPrivacyNodeDoesNotInitiateToStrangers(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": net.Endpoint("A"), "B": net.Endpoint("B")},
		func(c *Config) { c.Privacy = true })
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	anon := b.Address()
	waitUntil(t, 10*time.Second, func() bool { p, ok := a.Peer(anon); return ok && p.Anonymous })
	if err := a.Connect(anon); err == nil {
		t.Fatal("Connect to an unrecognised address succeeded in privacy mode")
	}
	if _, err := a.SendPrivate(anon, "hi"); err == nil {
		t.Fatal("SendPrivate to an unrecognised address succeeded in privacy mode")
	}
}
