package protocol

import (
	"crypto/rand"
	"testing"
)

func TestGCSRoundTripAndFalsePositives(t *testing.T) {
	for _, p := range []uint8{2, 8, DefaultGCSP} {
		ids := make([][16]byte, 1000)
		for i := range ids {
			rand.Read(ids[i][:])
		}
		g, err := DecodeGCS(BuildGCS(ids, p).Encode())
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			if !g.Contains(id) {
				t.Fatalf("P=%d: member missing", p)
			}
		}
		if p == DefaultGCSP {
			fp := 0
			for range 100000 {
				var x [16]byte
				rand.Read(x[:])
				if g.Contains(x) {
					fp++
				}
			}
			if fp > 30 { // expected ~6
				t.Fatalf("false positive rate too high: %d/100000", fp)
			}
			t.Logf("1000 ids -> %d bytes, %d/100000 false positives", len(BuildGCS(ids, p).Encode()), fp)
		}
	}
}

func TestGCSEmptyAndMalformed(t *testing.T) {
	g, err := DecodeGCS(BuildGCS(nil, DefaultGCSP).Encode())
	if err != nil || g.Contains([16]byte{1}) {
		t.Fatal("empty filter")
	}
	b := BuildGCS([][16]byte{{1}, {2}, {3}}, 8).Encode()
	if _, err := DecodeGCS(b[:len(b)-1]); err == nil {
		t.Fatal("truncated filter accepted")
	}
}

func FuzzDecodeGCS(f *testing.F) {
	f.Add(BuildGCS([][16]byte{{1}, {2}}, 8).Encode())
	f.Fuzz(func(t *testing.T, b []byte) { DecodeGCS(b) })
}
