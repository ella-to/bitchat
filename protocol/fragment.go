package protocol

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"
)

// DefaultFrameSize is the largest frame sent whole. Transports take frames
// of any size: Bluetooth cuts them into writes of at most 512 bytes (with a
// header of 9 bytes in the first and 5 in the others), and this one fills
// exactly five. Smaller frames waste airtime on headers; larger ones keep
// other traffic waiting behind them.
const DefaultFrameSize = 503 + 4*507

// DefaultFragmentChunk is the default number of original-frame bytes carried
// per fragment. With the header, sender and recipient IDs, the fragment
// header and a source route of up to four hops, the fragment stays within
// DefaultFrameSize.
const DefaultFragmentChunk = DefaultFrameSize - HeaderSize - 2*PeerIDSize - FragmentHeaderSize - (1 + 4*PeerIDSize)

// Split fragments an encoded frame (as produced by Packet.Marshal for
// original) into TypeFragment packets carrying at most chunk bytes each.
// Fragment packets inherit sender, recipient, timestamp, TTL and route from
// original and are never signed (the reassembled packet carries the
// signature).
func Split(original *Packet, frame []byte, chunk int) ([]*Packet, error) {
	if chunk < 64 {
		chunk = 64
	}
	total := (len(frame) + chunk - 1) / chunk
	if total == 0 || total > MaxFragments {
		return nil, fmt.Errorf("protocol: cannot fragment %d bytes into %d-byte chunks", len(frame), chunk)
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	out := make([]*Packet, 0, total)
	for i := 0; i < total; i++ {
		end := (i + 1) * chunk
		if end > len(frame) {
			end = len(frame)
		}
		f := Fragment{
			ID:           id,
			Index:        uint16(i),
			Total:        uint16(total),
			OriginalType: original.Type,
			Data:         frame[i*chunk : end],
		}
		out = append(out, &Packet{
			Type:      TypeFragment,
			TTL:       original.TTL,
			Timestamp: original.Timestamp,
			Sender:    original.Sender,
			Recipient: original.Recipient,
			Route:     original.Route,
			Payload:   f.Encode(),
		})
	}
	return out, nil
}

// Reassembler collects fragments and returns complete frames. It bounds
// memory with a maximum number of concurrent assemblies, a maximum total
// size per assembly and an expiry time. It is safe for concurrent use.
type Reassembler struct {
	mu        sync.Mutex
	parts     map[fragKey]*assembly
	MaxActive int           // concurrent assemblies (default 128)
	MaxBytes  int           // per assembly (default MaxFrameSize)
	Lifetime  time.Duration // without a new fragment (default 60s)
	now       func() time.Time
}

// maxLifetimes caps how long an assembly that keeps growing may take, in
// Lifetimes: a large file needs minutes on a slow radio.
const maxLifetimes = 10

type fragKey struct {
	sender PeerID
	id     [8]byte
}

type assembly struct {
	total   int
	got     int
	last    time.Time // when something last arrived
	size    int
	chunks  [][]byte
	created time.Time
}

// NewReassembler returns a reassembler with default limits.
func NewReassembler() *Reassembler {
	return &Reassembler{
		parts:     make(map[fragKey]*assembly),
		MaxActive: 128,
		MaxBytes:  MaxFrameSize,
		Lifetime:  60 * time.Second,
		now:       time.Now,
	}
}

// Add adds a fragment from sender. When the fragment completes its set, the
// reassembled frame is returned with done == true.
func (r *Reassembler) Add(sender PeerID, f *Fragment) (frame []byte, done bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.expireLocked(now)

	k := fragKey{sender, f.ID}
	a := r.parts[k]
	if a == nil {
		if len(r.parts) >= r.MaxActive {
			r.evictOldestLocked()
		}
		a = &assembly{total: int(f.Total), chunks: make([][]byte, f.Total), created: now, last: now}
		r.parts[k] = a
	}
	if int(f.Total) != a.total || int(f.Index) >= a.total {
		return nil, false
	}
	if a.chunks[f.Index] != nil {
		return nil, false // duplicate
	}
	if a.size+len(f.Data) > r.MaxBytes {
		delete(r.parts, k)
		return nil, false
	}
	a.chunks[f.Index] = f.Data
	a.last = now
	a.got++
	a.size += len(f.Data)
	if a.got < a.total {
		return nil, false
	}
	delete(r.parts, k)
	out := make([]byte, 0, a.size)
	for _, c := range a.chunks {
		out = append(out, c...)
	}
	return out, true
}

// Pending returns the number of incomplete assemblies.
func (r *Reassembler) Pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.parts)
}

func (r *Reassembler) expireLocked(now time.Time) {
	for k, a := range r.parts {
		if now.Sub(a.last) > r.Lifetime || now.Sub(a.created) > maxLifetimes*r.Lifetime {
			delete(r.parts, k)
		}
	}
}

func (r *Reassembler) evictOldestLocked() {
	var oldest fragKey
	var t time.Time
	first := true
	for k, a := range r.parts {
		if first || a.created.Before(t) {
			oldest, t, first = k, a.created, false
		}
	}
	if !first {
		delete(r.parts, oldest)
	}
}
