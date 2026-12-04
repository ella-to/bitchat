package protocol

import (
	"encoding/binary"
	"errors"
	"slices"
)

// Golomb-coded sets (GCS) compactly summarise which packets a node already
// has. A node sends its filter in a TypeRequestSync packet; neighbours
// answer with stored packets whose IDs are not in it. False positives
// (rate 2^-P) only mean a packet is not re-sent in this round.
//
// Each 16-byte frame ID is mapped to h = BE64(id[0:8]) mod (N << P); the
// sorted values are delta-encoded with Golomb-Rice parameter P.
//
// RequestSync payload:
//
//	version u8 (1) || P u8 || N u32 (items, sets the modulus) ||
//	K u32 (distinct values encoded) || rice-coded bits

const (
	gcsVersion = 1
	// DefaultGCSP gives a 1/16384 false positive rate (~2 KB per 1000 IDs).
	DefaultGCSP = 14
	// MaxGCSItems bounds a filter.
	MaxGCSItems = 1 << 14
)

// GCS is a decoded Golomb-coded set.
type GCS struct {
	P      uint8
	N      uint32
	values []uint64 // sorted, decoded lazily
	bits   []byte
}

func gcsHash(id [16]byte, n uint32, p uint8) uint64 {
	m := uint64(n) << p
	if m == 0 {
		return 0
	}
	return binary.BigEndian.Uint64(id[:8]) % m
}

// BuildGCS builds a filter over frame IDs.
func BuildGCS(ids [][16]byte, p uint8) *GCS {
	if len(ids) > MaxGCSItems {
		ids = ids[:MaxGCSItems]
	}
	n := uint32(len(ids))
	vals := make([]uint64, len(ids))
	for i, id := range ids {
		vals[i] = gcsHash(id, n, p)
	}
	slices.Sort(vals)
	vals = slices.Compact(vals)

	var w bitWriter
	var last uint64
	for _, v := range vals {
		d := v - last
		last = v
		for q := d >> p; q > 0; q-- {
			w.write(1, 1)
		}
		w.write(0, 1)
		w.write(d&(1<<p-1), int(p))
	}
	return &GCS{P: p, N: n, values: vals, bits: w.bytes()}
}

// Contains reports whether id may be in the set.
func (g *GCS) Contains(id [16]byte) bool {
	if g.N == 0 {
		return false
	}
	h := gcsHash(id, g.N, g.P)
	_, ok := slices.BinarySearch(g.values, h)
	return ok
}

// Len returns the number of items the filter was built from.
func (g *GCS) Len() int { return int(g.N) }

// Encode returns the RequestSync payload.
func (g *GCS) Encode() []byte {
	b := []byte{gcsVersion, g.P}
	b = binary.BigEndian.AppendUint32(b, g.N)
	b = binary.BigEndian.AppendUint32(b, uint32(len(g.values)))
	return append(b, g.bits...)
}

// DecodeGCS parses a RequestSync payload.
func DecodeGCS(b []byte) (*GCS, error) {
	if len(b) < 10 || b[0] != gcsVersion {
		return nil, ErrMalformed
	}
	g := &GCS{P: b[1], N: binary.BigEndian.Uint32(b[2:6]), bits: b[10:]}
	k := binary.BigEndian.Uint32(b[6:10])
	if g.P == 0 || g.P > 32 || g.N > MaxGCSItems || k > g.N {
		return nil, ErrMalformed
	}
	r := bitReader{b: g.bits}
	var last uint64
	g.values = make([]uint64, 0, k)
	for range k {
		var q uint64
		for {
			bit, ok := r.read(1)
			if !ok {
				return nil, ErrMalformed
			}
			if bit == 0 {
				break
			}
			if q++; q > 1<<20 {
				return nil, errors.New("protocol: gcs quotient overflow")
			}
		}
		rem, ok := r.read(int(g.P))
		if !ok {
			return nil, ErrMalformed
		}
		last += q<<g.P | rem
		g.values = append(g.values, last)
	}
	return g, nil
}

type bitWriter struct {
	buf  []byte
	nbit int
}

func (w *bitWriter) write(v uint64, n int) {
	for i := n - 1; i >= 0; i-- {
		if w.nbit%8 == 0 {
			w.buf = append(w.buf, 0)
		}
		if v>>uint(i)&1 == 1 {
			w.buf[len(w.buf)-1] |= 1 << (7 - uint(w.nbit%8))
		}
		w.nbit++
	}
}

func (w *bitWriter) bytes() []byte { return w.buf }

type bitReader struct {
	b   []byte
	pos int
}

func (r *bitReader) read(n int) (uint64, bool) {
	var v uint64
	for range n {
		if r.pos >= len(r.b)*8 {
			return 0, false
		}
		bit := r.b[r.pos/8] >> (7 - uint(r.pos%8)) & 1
		v = v<<1 | uint64(bit)
		r.pos++
	}
	return v, true
}
