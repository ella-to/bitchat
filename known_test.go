package bitchat

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/memory"
)

// injector is a transport with one link through which a test feeds raw
// frames into a node.
type injector struct {
	mu sync.Mutex
	h  transport.Handler
}

func (i *injector) Name() string { return "inject" }
func (i *injector) Start(h transport.Handler) error {
	i.mu.Lock()
	i.h = h
	i.mu.Unlock()
	h.LinkUp(i, "in", transport.LinkInfo{})
	return nil
}
func (i *injector) Send(transport.LinkID, []byte) error { return nil }
func (i *injector) Close() error                        { return nil }
func (i *injector) frame(f []byte) {
	i.mu.Lock()
	h := i.h
	i.mu.Unlock()
	h.Frame(i, "in", f)
}

// inject sends pkt into the node through inj, fragmenting it like a node
// would.
func inject(t *testing.T, inj *injector, pkt *protocol.Packet) {
	t.Helper()
	frame, err := pkt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) <= 512 {
		inj.frame(frame)
		return
	}
	frags, err := protocol.Split(pkt, frame, protocol.DefaultFragmentChunk)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frags {
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		inj.frame(b)
	}
}

func signedPublic(t *testing.T, id *identity.Identity, text string) *protocol.Packet {
	t.Helper()
	pkt := &protocol.Packet{Type: protocol.TypeMessage, TTL: 3, Timestamp: nowMillis(), Sender: id.PeerID(), Payload: []byte(text)}
	if err := id.SignPacket(pkt); err != nil {
		t.Fatal(err)
	}
	return pkt
}

func signedAnnounce(t *testing.T, id *identity.Identity, nick string) *protocol.Packet {
	t.Helper()
	a := protocol.Announcement{Nickname: nick, KEMKey: id.Public().KEMKey(), SigningKey: id.Public().SigningKey()}
	payload, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	pkt := &protocol.Packet{Type: protocol.TypeAnnounce, TTL: 3, Timestamp: nowMillis(), Sender: id.PeerID(), Payload: payload}
	if err := id.SignPacket(pkt); err != nil {
		t.Fatal(err)
	}
	return pkt
}

func injectedNode(t *testing.T) (*testNode, *injector) {
	t.Helper()
	inj := &injector{}
	nodes := newTestNodesWith(t, map[string]transport.Transport{"N": inj})
	return nodes["N"], inj
}

// TestSignedMessageWaitsForKeys: a signed message from an unknown sender is
// held back, then surfaces verified once the sender's announce arrives.
func TestSignedMessageWaitsForKeys(t *testing.T) {
	n, inj := injectedNode(t)
	x, _ := identity.Generate()

	inject(t, inj, signedPublic(t, x, "early bird"))
	noMatch(t, n, 300*time.Millisecond, func(m PublicMessage) bool { return true })

	inject(t, inj, signedAnnounce(t, x, "xavier"))
	m := waitFor(t, n, 3*time.Second, func(m PublicMessage) bool { return m.Text == "early bird" })
	if !m.Verified || m.From != x.PeerID() || m.Nickname != "xavier" {
		t.Fatalf("released message: %+v", m)
	}
}

// TestAddPeerReleasesAndVerifies: pinning the sender's keys releases held
// messages, and later messages verify at once.
func TestAddPeerReleasesAndVerifies(t *testing.T) {
	n, inj := injectedNode(t)
	x, _ := identity.Generate()

	inject(t, inj, signedPublic(t, x, "held"))
	noMatch(t, n, 200*time.Millisecond, func(m PublicMessage) bool { return true })
	id, err := n.AddPeer(x.Public(), "xavier")
	if err != nil || id != x.PeerID() {
		t.Fatalf("AddPeer: %v %v", id, err)
	}
	if m := waitFor(t, n, 3*time.Second, func(m PublicMessage) bool { return m.Text == "held" }); !m.Verified {
		t.Fatal("not verified")
	}
	inject(t, inj, signedPublic(t, x, "later"))
	if m := waitFor(t, n, 3*time.Second, func(m PublicMessage) bool { return m.Text == "later" }); !m.Verified {
		t.Fatal("not verified")
	}
	pub, ok := n.PeerIdentity(x.PeerID())
	if !ok || !pub.Equal(x.Public()) {
		t.Fatal("PeerIdentity")
	}
	if _, err := n.AddPeer(n.Identity().Public(), "me"); err == nil {
		t.Fatal("added self")
	}
}

// TestPinnedPeerSurvivesForgetting: pinned peers are not dropped by the
// maintenance loop even though they were never seen.
func TestPinnedPeerSurvivesForgetting(t *testing.T) {
	n, _ := injectedNode(t)
	x, _ := identity.Generate()
	if _, err := n.AddPeer(x.Public(), "xavier"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond) // at least one maintenance tick
	p, ok := n.Peer(x.PeerID())
	if !ok || p.Online || p.Fingerprint != x.Public().FingerprintHex() || p.Nickname != "xavier" {
		t.Fatalf("pinned peer: %+v %v", p, ok)
	}
}

// TestPinnedKeysCannotBeReplaced: an announce for a pinned ID with other
// keys is rejected (as if a 64-bit peer ID collision were found).
func TestPinnedKeysCannotBeReplaced(t *testing.T) {
	n, inj := injectedNode(t)
	x, _ := identity.Generate()
	other, _ := identity.Generate()
	// Pin "other"'s keys under x's ID, simulating a collision.
	n.mu.Lock()
	n.peers[x.PeerID()] = &peer{id: x.PeerID(), pub: other.Public(), pinned: true, nickname: "pinned"}
	n.mu.Unlock()

	inject(t, inj, signedAnnounce(t, x, "impostor"))
	time.Sleep(300 * time.Millisecond)
	p, _ := n.Peer(x.PeerID())
	if p.Nickname != "pinned" || p.Online || p.Fingerprint != other.Public().FingerprintHex() {
		t.Fatalf("pinned peer was replaced: %+v", p)
	}
}

func TestGroupFile(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C", "D")
	a, b, c, d := nodes["A"], nodes["B"], nodes["C"], nodes["D"]
	net.Connect("A", "B")
	net.Connect("B", "C")
	net.Connect("C", "D")
	waitPeer(t, a, c.ID())
	gid, err := a.CreateGroup("photos", b.ID(), c.ID())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, b, 10*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })
	waitFor(t, c, 10*time.Second, func(e GroupJoined) bool { return e.Group.ID == gid })

	data := bytes.Repeat([]byte("picture"), 3000) // 21 KB, many fragments
	fid, err := a.SendGroupFile(gid, "cat.jpg", "image/jpeg", data)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*testNode{b, c} {
		f := waitFor(t, m, 10*time.Second, func(e GroupFileReceived) bool { return e.File.ID == fid })
		if !f.Verified || f.GroupID != gid || f.From != a.ID() || f.File.Name != "cat.jpg" ||
			f.File.MIME != "image/jpeg" || !bytes.Equal(f.File.Content, data) {
			t.Fatalf("%s: bad group file %+v", m.name, f.File.Name)
		}
	}
	noMatch(t, d, 500*time.Millisecond, func(e GroupFileReceived) bool { return true })

	// A text message with a caller-chosen ID.
	if _, err := b.SendGroupID(gid, "fixed-id-1", "nice"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, a, 5*time.Second, func(m GroupMessage) bool { return m.ID == "fixed-id-1" && m.Verified })
	if _, err := b.SendGroupID(gid, "", "x"); err == nil {
		t.Fatal("empty message ID accepted")
	}
}

// TestCourierFallbackWhenHandshakeFails: a peer that still looks online
// but stopped answering gets its message through a courier.
func TestCourierFallbackWhenHandshakeFails(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodesWith(t, map[string]transport.Transport{
		"A": net.Endpoint("A"), "R": net.Endpoint("R"), "B": net.Endpoint("B"),
	}, func(c *Config) {
		c.AnnounceInterval = 30 * time.Second // B keeps looking online
		c.HandshakeTimeout = 300 * time.Millisecond
		c.Courier = c.Nickname == "R"
	})
	a, r, b := nodes["A"], nodes["R"], nodes["B"]
	net.Connect("A", "R")
	net.Connect("R", "B")
	waitPeer(t, a, b.ID())

	net.Disconnect("R", "B")
	id, err := a.SendPrivateID(b.ID(), "msg-1", "are you there?")
	if err != nil || id != "msg-1" {
		t.Fatal(id, err)
	}
	// Three handshake attempts fail, then the message goes to the courier.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n, _ := r.couriers.stats(); n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("message never reached the courier")
		}
		time.Sleep(50 * time.Millisecond)
	}
	noMatch(t, a, 10*time.Millisecond, func(e SendFailed) bool { return true })

	// B comes back and announces (link up): the courier delivers, B acks.
	net.Connect("R", "B")
	m := waitFor(t, b, 40*time.Second, func(m PrivateMessage) bool { return m.ID == "msg-1" })
	if !m.ViaCourier || m.From != a.ID() {
		t.Fatalf("got %+v", m)
	}
	waitFor(t, a, 10*time.Second, func(e Delivered) bool { return e.MessageID == "msg-1" })
}
