package ble

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"
)

// Link-layer chunking.
//
// GATT writes and notifications carry at most (ATT_MTU - 3) bytes, and
// some platforms (BlueZ, WinRT GATT servers) cannot tell which central a
// write came from. Each frame is therefore split into self-describing
// chunks tagged with a random per-frame tag, so chunks from several
// senders interleaving on one shared link still reassemble correctly:
//
//	byte 0     0xB0 | flags   (0x01 = first chunk, 0x02 = last chunk)
//	bytes 1-4  tag            (random u32, identical for all chunks of a frame)
//	bytes 5-8  total length   (u32, first chunk only)
//	...        data
//
// Within one sender, chunks of a frame arrive in order (GATT is ordered).

const (
	chunkMagic     = 0xB0
	chunkMagicMask = 0xF0
	chunkFirst     = 0x01
	chunkLast      = 0x02

	// MinMTU is the smallest usable chunk size (ATT default MTU 23 - 3).
	MinMTU = 20

	firstHeader = 9
	contHeader  = 5

	maxFrame        = 2 << 20
	maxPartials     = 32
	partialLifetime = 30 * time.Second
)

// splitFrame splits frame into chunks of at most mtu bytes.
func splitFrame(frame []byte, mtu int) [][]byte {
	if mtu < MinMTU {
		mtu = MinMTU
	}
	var tagb [4]byte
	rand.Read(tagb[:])
	var chunks [][]byte
	rest := frame
	first := true
	for first || len(rest) > 0 {
		hdr := contHeader
		if first {
			hdr = firstHeader
		}
		n := min(mtu-hdr, len(rest))
		c := make([]byte, 0, hdr+n)
		flags := byte(chunkMagic)
		if first {
			flags |= chunkFirst
		}
		if n == len(rest) {
			flags |= chunkLast
		}
		c = append(c, flags)
		c = append(c, tagb[:]...)
		if first {
			c = binary.BigEndian.AppendUint32(c, uint32(len(frame)))
		}
		c = append(c, rest[:n]...)
		chunks = append(chunks, c)
		rest = rest[n:]
		first = false
	}
	return chunks
}

// assembler reassembles chunks received on one link.
type assembler struct {
	mu       sync.Mutex
	partials map[uint32]*partial
}

type partial struct {
	total   int
	buf     []byte
	started time.Time
}

func newAssembler() *assembler { return &assembler{partials: map[uint32]*partial{}} }

// add consumes one chunk and returns a completed frame, if any.
func (a *assembler) add(c []byte, now time.Time) []byte {
	if len(c) < contHeader || c[0]&chunkMagicMask != chunkMagic {
		return nil
	}
	flags := c[0]
	tag := binary.BigEndian.Uint32(c[1:5])

	a.mu.Lock()
	defer a.mu.Unlock()

	var data []byte
	p := a.partials[tag]
	if flags&chunkFirst != 0 {
		if len(c) < firstHeader {
			return nil
		}
		total := int(binary.BigEndian.Uint32(c[5:9]))
		if total > maxFrame {
			return nil
		}
		a.gcLocked(now)
		if len(a.partials) >= maxPartials {
			a.evictLocked()
		}
		p = &partial{total: total, buf: make([]byte, 0, total), started: now}
		a.partials[tag] = p
		data = c[firstHeader:]
	} else {
		if p == nil {
			return nil // missed the first chunk
		}
		data = c[contHeader:]
	}
	if len(p.buf)+len(data) > p.total {
		delete(a.partials, tag)
		return nil
	}
	p.buf = append(p.buf, data...)
	if flags&chunkLast == 0 {
		return nil
	}
	delete(a.partials, tag)
	if len(p.buf) != p.total {
		return nil
	}
	return p.buf
}

func (a *assembler) gcLocked(now time.Time) {
	for k, p := range a.partials {
		if now.Sub(p.started) > partialLifetime {
			delete(a.partials, k)
		}
	}
}

func (a *assembler) evictLocked() {
	var oldest uint32
	var t time.Time
	first := true
	for k, p := range a.partials {
		if first || p.started.Before(t) {
			oldest, t, first = k, p.started, false
		}
	}
	delete(a.partials, oldest)
}
