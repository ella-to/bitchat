package protocol

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func pid(b byte) PeerID {
	var p PeerID
	for i := range p {
		p[i] = b
	}
	return p
}

func TestPacketRoundTrip(t *testing.T) {
	rcpt := pid(2)
	sig := make([]byte, SignatureSize)
	rand.Read(sig)
	cases := []*Packet{
		{Type: TypeMessage, TTL: 7, Timestamp: 1234567890123, Sender: pid(1), Payload: []byte("hello")},
		{Type: TypeMessage, TTL: 3, Timestamp: 1, Sender: pid(1), Recipient: &rcpt, Payload: []byte(strings.Repeat("compress me ", 200)), Signature: sig},
		{Type: TypeNoiseEncrypted, TTL: 7, Sender: pid(1), Recipient: &rcpt, Route: []PeerID{pid(5), pid(6)}, Payload: bytes.Repeat([]byte{9}, 3000)},
		{Type: TypeLeave, Sender: pid(1), Payload: []byte{}},
	}
	for i, p := range cases {
		for _, opts := range []EncodeOptions{{}, {Pad: true}, {Compress: true}, {Pad: true, Compress: true}} {
			b, err := p.Encode(opts)
			if err != nil {
				t.Fatalf("case %d: encode: %v", i, err)
			}
			q, err := Decode(b)
			if err != nil {
				t.Fatalf("case %d %+v: decode: %v", i, opts, err)
			}
			if q.Type != p.Type || q.TTL != p.TTL || q.Timestamp != p.Timestamp || q.Sender != p.Sender {
				t.Fatalf("case %d: header mismatch", i)
			}
			if (p.Recipient == nil) != (q.Recipient == nil) || (p.Recipient != nil && *p.Recipient != *q.Recipient) {
				t.Fatalf("case %d: recipient mismatch", i)
			}
			if !bytes.Equal(p.Payload, q.Payload) || !bytes.Equal(p.Signature, q.Signature) {
				t.Fatalf("case %d: payload/signature mismatch", i)
			}
			if len(p.Route) != len(q.Route) {
				t.Fatalf("case %d: route mismatch", i)
			}
		}
	}
}

func TestCompressionApplied(t *testing.T) {
	p := &Packet{Type: TypeMessage, Sender: pid(1), Payload: []byte(strings.Repeat("a", 4000))}
	b, _ := p.Encode(EncodeOptions{Compress: true})
	if b[offFlags]&FlagIsCompressed == 0 || len(b) > 200 {
		t.Fatalf("expected compression, got %d bytes flags=%x", len(b), b[offFlags])
	}
}

func TestPaddingBuckets(t *testing.T) {
	p := &Packet{Type: TypeMessage, Sender: pid(1), Payload: []byte("x")}
	b, _ := p.Encode(EncodeOptions{Pad: true})
	if len(b) != 256 {
		t.Fatalf("want 256, got %d", len(b))
	}
}

func TestDecompressionBomb(t *testing.T) {
	p := &Packet{Type: TypeMessage, Sender: pid(1), Payload: []byte(strings.Repeat("a", 4000))}
	b, _ := p.Encode(EncodeOptions{Compress: true})
	// Inflate the declared original size beyond the ratio cap.
	off := HeaderSize + PeerIDSize
	b[off], b[off+1], b[off+2], b[off+3] = 0x7f, 0xff, 0xff, 0xff
	if _, err := Decode(b); err == nil {
		t.Fatal("expected error")
	}
}

func TestSigningBytesTTLInvariant(t *testing.T) {
	p := &Packet{Type: TypeMessage, TTL: 7, Sender: pid(1), Payload: []byte("hi")}
	a, _ := p.SigningBytes()
	p.TTL = 2
	p.Signature = make([]byte, SignatureSize)
	b, _ := p.SigningBytes()
	if !bytes.Equal(a, b) {
		t.Fatal("signing bytes depend on TTL/signature")
	}
}

func TestFrameIDTTLInvariant(t *testing.T) {
	p := &Packet{Type: TypeMessage, TTL: 7, Sender: pid(1), Payload: []byte("hi")}
	b, _ := p.Marshal()
	if FrameID(b) != FrameID(WithTTL(b, 3)) {
		t.Fatal("frame id changed with ttl")
	}
	if FrameTTL(WithTTL(b, 3)) != 3 {
		t.Fatal("WithTTL")
	}
}

func TestFragmentRoundTrip(t *testing.T) {
	rcpt := pid(2)
	orig := &Packet{Type: TypeNoiseHandshake, TTL: 7, Timestamp: 99, Sender: pid(1), Recipient: &rcpt, Payload: bytes.Repeat([]byte{1, 2, 3}, 3000)}
	frame, err := orig.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	frags, err := Split(orig, frame, DefaultFragmentChunk)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReassembler()
	var out []byte
	// Deliver in reverse order with a duplicate.
	for i := len(frags) - 1; i >= 0; i-- {
		fb, err := frags[i].Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if len(fb) > DefaultFrameSize {
			t.Fatalf("fragment frame %d is %d bytes (> %d)", i, len(fb), DefaultFrameSize)
		}
		fp, err := Decode(fb)
		if err != nil {
			t.Fatal(err)
		}
		f, err := DecodeFragment(fp.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if i == 3 {
			r.Add(fp.Sender, f)
		}
		if b, done := r.Add(fp.Sender, f); done {
			out = b
		}
	}
	got, err := Decode(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Payload, orig.Payload) {
		t.Fatal("reassembled payload mismatch")
	}
}

func TestAnnouncementRoundTrip(t *testing.T) {
	a := &Announcement{Nickname: "alice", KEMKey: bytes.Repeat([]byte{1}, 1184), SigningKey: bytes.Repeat([]byte{2}, 1952), Neighbors: []PeerID{pid(3)}, Capabilities: 5}
	b, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c, err := DecodeAnnouncement(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Nickname != a.Nickname || !bytes.Equal(c.KEMKey, a.KEMKey) || !bytes.Equal(c.SigningKey, a.SigningKey) || len(c.Neighbors) != 1 || c.Capabilities != 5 {
		t.Fatalf("mismatch: %+v", c)
	}
}

func TestPrivateMessageAndFile(t *testing.T) {
	m := &PrivateMessage{ID: "abc", Content: "secret"}
	b, _ := m.Encode()
	m2, err := DecodePrivateMessage(b)
	if err != nil || *m2 != *m {
		t.Fatalf("pm: %v %+v", err, m2)
	}
	f := &File{ID: "1", Name: "a.txt", MIME: "text/plain", Content: bytes.Repeat([]byte{7}, 70000)}
	fb, _ := f.Encode()
	f2, err := DecodeFile(fb)
	if err != nil || f2.Name != f.Name || !bytes.Equal(f2.Content, f.Content) {
		t.Fatal("file mismatch")
	}
}

func FuzzDecode(f *testing.F) {
	p := &Packet{Type: TypeMessage, TTL: 7, Sender: pid(1), Payload: []byte(strings.Repeat("hello ", 100))}
	b, _ := p.Marshal()
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := Decode(data)
		if err != nil {
			return
		}
		if _, err := pkt.Encode(EncodeOptions{}); err != nil {
			t.Fatalf("re-encode of decoded packet failed: %v", err)
		}
	})
}
