package identity

import (
	"bytes"
	"path/filepath"
	"testing"

	"ella.to/bitchat/protocol"
)

func TestDeterministicFromSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{42}, SeedSize)
	a, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := FromSeed(seed)
	if !a.Public().Equal(b.Public()) || a.PeerID() != b.PeerID() {
		t.Fatal("derivation not deterministic")
	}
	if len(a.Public().KEMKey()) != KEMPublicKeySize || len(a.Public().SigningKey()) != SigningKeySize {
		t.Fatal("bad key sizes")
	}
}

func TestSignVerifyPacket(t *testing.T) {
	id, _ := Generate()
	p := &protocol.Packet{Type: protocol.TypeMessage, TTL: 7, Sender: id.PeerID(), Payload: []byte("hi")}
	if err := id.SignPacket(p); err != nil {
		t.Fatal(err)
	}
	if len(p.Signature) != protocol.SignatureSize {
		t.Fatalf("signature size %d", len(p.Signature))
	}
	frame, _ := p.Marshal()
	q, err := protocol.Decode(protocol.WithTTL(frame, 2))
	if err != nil {
		t.Fatal(err)
	}
	if err := id.Public().VerifyPacket(q); err != nil {
		t.Fatalf("verify after relay: %v", err)
	}
	q.Payload = []byte("ho")
	if err := id.Public().VerifyPacket(q); err == nil {
		t.Fatal("tampered packet verified")
	}
	if err := id.Public().Verify(ContextHandshake, []byte("x"), p.Signature); err == nil {
		t.Fatal("cross-context signature verified")
	}
}

func TestKEM(t *testing.T) {
	id, _ := Generate()
	ss, ct := id.Public().Encapsulate()
	ss2, err := id.Decapsulate(ct)
	if err != nil || !bytes.Equal(ss, ss2) {
		t.Fatal("kem mismatch")
	}
}

func TestLoadOrCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "id")
	a, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.PeerID() != b.PeerID() {
		t.Fatal("reload mismatch")
	}
}
