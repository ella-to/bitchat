package noise

import (
	"bytes"
	"testing"
	"time"

	"ella.to/bitchat/identity"
)

func runHandshake(t *testing.T, a, b *identity.Identity) (*Session, *Session, []int) {
	t.Helper()
	prologue := []byte("test")
	i := NewInitiator(a, prologue)
	r := NewResponder(b, prologue)
	var sizes []int
	src, dst := i, r
	for step := 1; step <= 4; step++ {
		msg, err := src.WriteMessage([]byte("p"))
		if err != nil {
			t.Fatalf("step %d write: %v", step, err)
		}
		sizes = append(sizes, len(msg))
		p, err := dst.ReadMessage(msg)
		if err != nil {
			t.Fatalf("step %d read: %v", step, err)
		}
		if string(p) != "p" {
			t.Fatalf("step %d payload %q", step, p)
		}
		src, dst = dst, src
	}
	si, err := i.Session()
	if err != nil {
		t.Fatal(err)
	}
	sr, err := r.Session()
	if err != nil {
		t.Fatal(err)
	}
	return si, sr, sizes
}

func TestHandshakeAndTransport(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	si, sr, sizes := runHandshake(t, a, b)

	want := []int{Msg1Size + 1, Msg2Size + 1 + tagLen, Msg3Size + 1 + tagLen, Msg4Size + 1 + tagLen}
	for k := range want {
		if sizes[k] != want[k] {
			t.Fatalf("msg %d size %d want %d", k+1, sizes[k], want[k])
		}
	}
	t.Logf("handshake message sizes: %v (total %d bytes)", sizes, sizes[0]+sizes[1]+sizes[2]+sizes[3])

	if !si.Remote().Equal(b.Public()) || !sr.Remote().Equal(a.Public()) {
		t.Fatal("remote identities wrong")
	}
	if !bytes.Equal(si.HandshakeHash(), sr.HandshakeHash()) {
		t.Fatal("handshake hash mismatch")
	}

	ct, _ := si.Encrypt(nil, []byte("hello responder"))
	pt, err := sr.Decrypt(nil, ct)
	if err != nil || string(pt) != "hello responder" {
		t.Fatalf("decrypt: %v %q", err, pt)
	}
	if _, err := sr.Decrypt(nil, ct); err != ErrReplay {
		t.Fatalf("replay not detected: %v", err)
	}
	ct2, _ := sr.Encrypt([]byte("ad"), []byte("hello initiator"))
	if _, err := si.Decrypt(nil, ct2); err == nil {
		t.Fatal("wrong AD accepted")
	}
}

func TestOutOfOrderTransport(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	si, sr, _ := runHandshake(t, a, b)
	var msgs [][]byte
	for i := range 2000 {
		m, _ := si.Encrypt(nil, []byte{byte(i)})
		msgs = append(msgs, m)
	}
	// Deliver 1500..1999 first, then 1000..1499 (within window), then 0 (too old).
	for _, m := range msgs[1500:] {
		if _, err := sr.Decrypt(nil, m); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range msgs[1000:1500] {
		if _, err := sr.Decrypt(nil, m); err != nil {
			t.Fatalf("in-window reorder rejected: %v", err)
		}
	}
	if _, err := sr.Decrypt(nil, msgs[0]); err != ErrReplay {
		t.Fatalf("stale message accepted: %v", err)
	}
	if _, err := sr.Decrypt(nil, msgs[1700]); err != ErrReplay {
		t.Fatalf("replay accepted: %v", err)
	}
}

func TestTamperedHandshakeFails(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	i := NewInitiator(a, nil)
	r := NewResponder(b, nil)
	m1, _ := i.WriteMessage(nil)
	if _, err := r.ReadMessage(m1); err != nil {
		t.Fatal(err)
	}
	m2, _ := r.WriteMessage(nil)
	m2[len(m2)-100] ^= 1
	if _, err := i.ReadMessage(m2); err == nil {
		t.Fatal("tampered message accepted")
	}
}

func TestPrologueMismatchFails(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	i := NewInitiator(a, []byte("x"))
	r := NewResponder(b, []byte("y"))
	m1, _ := i.WriteMessage(nil)
	r.ReadMessage(m1)
	m2, _ := r.WriteMessage(nil)
	if _, err := i.ReadMessage(m2); err == nil {
		t.Fatal("prologue mismatch not detected")
	}
}

func TestOutOfOrderHandshake(t *testing.T) {
	a, _ := identity.Generate()
	i := NewInitiator(a, nil)
	if _, err := i.ReadMessage(make([]byte, 2000)); err != ErrOutOfOrder {
		t.Fatalf("got %v", err)
	}
}

func BenchmarkHandshake(b *testing.B) {
	x, _ := identity.Generate()
	y, _ := identity.Generate()
	for b.Loop() {
		i := NewInitiator(x, nil)
		r := NewResponder(y, nil)
		src, dst := i, r
		for range 4 {
			m, _ := src.WriteMessage(nil)
			if _, err := dst.ReadMessage(m); err != nil {
				b.Fatal(err)
			}
			src, dst = dst, src
		}
	}
}

func TestRekeyRatchet(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	si, sr, _ := runHandshake(t, a, b)
	si.SetRekeyPolicy(0, 10) // new key every 10 messages

	var msgs [][]byte
	for i := range 55 {
		m, err := si.Encrypt(nil, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		msgs = append(msgs, m)
	}
	if si.SendEpoch() != 5 {
		t.Fatalf("epoch %d, want 5", si.SendEpoch())
	}
	// Deliver epoch 0, then jump to epoch 3 (skip 1-2), then stragglers.
	for _, m := range msgs[:10] {
		if _, err := sr.Decrypt(nil, m); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range msgs[30:40] {
		if _, err := sr.Decrypt(nil, m); err != nil {
			t.Fatalf("fast-forward failed: %v", err)
		}
	}
	if _, err := sr.Decrypt(nil, msgs[25]); err != nil { // previous epoch (2) still accepted
		t.Fatalf("previous-epoch straggler rejected: %v", err)
	}
	if _, err := sr.Decrypt(nil, msgs[15]); err != ErrReplay { // epoch 1: key erased
		t.Fatalf("old epoch accepted: %v", err)
	}
	if _, err := sr.Decrypt(nil, msgs[35]); err != ErrReplay {
		t.Fatalf("replay accepted: %v", err)
	}
	for _, m := range msgs[40:] {
		if _, err := sr.Decrypt(nil, m); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRekeyForgedEpochDoesNotAdvance(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	si, sr, _ := runHandshake(t, a, b)
	m, _ := si.Encrypt(nil, []byte("x"))
	forged := append([]byte(nil), m...)
	forged[1] = 5 // epoch 5, garbage auth
	if _, err := sr.Decrypt(nil, forged); err == nil {
		t.Fatal("forged epoch accepted")
	}
	if _, err := sr.Decrypt(nil, m); err != nil {
		t.Fatalf("receiver state corrupted by forged epoch: %v", err)
	}
}

func TestRekeyByTime(t *testing.T) {
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	si, sr, _ := runHandshake(t, a, b)
	clock := time.Now()
	si.now = func() time.Time { return clock }
	si.SetRekeyPolicy(time.Minute, 0)
	m1, _ := si.Encrypt(nil, []byte("1"))
	clock = clock.Add(2 * time.Minute)
	m2, _ := si.Encrypt(nil, []byte("2"))
	if si.SendEpoch() != 1 {
		t.Fatal("time-based rekey did not happen")
	}
	for _, m := range [][]byte{m2, m1} {
		if _, err := sr.Decrypt(nil, m); err != nil {
			t.Fatal(err)
		}
	}
}
