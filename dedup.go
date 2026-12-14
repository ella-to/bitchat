package bitchat

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"

	"ella.to/bitchat/protocol"
)

// dedup is a bounded, time-limited set of IDs: "have I seen this before?".
// It backs duplicate suppression of frames and broadcasts and the replay
// memory for private deliveries.
//
// Design notes (why not a Bloom filter or a trie):
//
//   - IDs here are hashes or random, so they share no prefixes; a trie
//     would be all pointers and larger than a flat table.
//   - A Bloom filter is compact but answers "seen" for IDs it never saw.
//     Here that silently drops a genuine message, and it cannot forget, so
//     it would need rotating filters anyway.
//   - Everything remembered expires (packets carry an authenticated
//     timestamp or expiry), so the set only needs to cover a time window.
//
// So this is an exact set over the first 8 bytes of each ID, split into
// generations by time. The current generation is a map; a closed one is a
// sorted array (8 bytes per ID, binary search). Expiry drops a whole
// generation at once: no per-entry timestamps. An accidental 64-bit
// collision needs about 2^64/n tries per insert, and an attacker cannot aim
// one at a message it cannot predict (IDs cover random IDs or signatures).
type dedup struct {
	mu     sync.Mutex
	closed []dedupGen          // oldest first, immutable sorted keys
	cur    map[uint64]struct{} // generation being filled
	start  time.Time           // when cur was opened
	span   time.Duration       // length of a generation
	maxAge time.Duration
	max    int
	count  int
}

type dedupGen struct {
	end  time.Time // no entry in here is newer than this
	keys []uint64  // sorted
}

// dedupGenerations is how many generations cover maxAge. Entries live
// between maxAge and maxAge + maxAge/dedupGenerations.
const dedupGenerations = 8

func newDedup(max int, maxAge time.Duration) *dedup {
	return &dedup{cur: map[uint64]struct{}{}, span: maxAge / dedupGenerations, maxAge: maxAge, max: max}
}

func dedupKey(id [16]byte) uint64 { return binary.BigEndian.Uint64(id[:8]) }

// firstDelivery reports whether a private message/file ID from a sender is
// new. Messages can legitimately arrive twice (a routed send retried by
// flooding, or a courier copy), so receivers deduplicate by message ID.
func (n *Node) firstDelivery(from PeerID, msgID string) bool {
	h := sha256.Sum256(append(from[:], msgID...))
	var k [16]byte
	copy(k[:], h[:])
	return n.delivered.add(k, time.Now())
}

// wasDelivered reports whether firstDelivery saw a message before.
func (n *Node) wasDelivered(from PeerID, msgID string) bool {
	h := sha256.Sum256(append(from[:], msgID...))
	n.delivered.mu.Lock()
	defer n.delivered.mu.Unlock()
	return n.delivered.hasLocked(binary.BigEndian.Uint64(h[:8]))
}

// firstContent reports whether a verified broadcast is new, whatever its
// wire encoding, and returns its content ID. Call it only after the
// signature (if any) has been checked: recording an ID earlier would let a
// forged copy suppress the genuine message.
func (n *Node) firstContent(pkt *protocol.Packet) ([16]byte, bool) {
	id, err := protocol.ContentID(pkt)
	if err != nil {
		return id, false
	}
	return id, n.content.add(id, time.Now())
}

// add records id and reports whether it was new.
func (d *dedup) add(id [16]byte, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expireLocked(now)
	k := dedupKey(id)
	if d.hasLocked(k) {
		return false
	}
	if d.start.IsZero() {
		d.start = now
	}
	// Close the current generation when it is old enough, or holds half
	// the budget (so dropping the oldest generation always frees room).
	if len(d.cur) > 0 && (now.Sub(d.start) >= d.span || len(d.cur) >= max(d.max/2, 1)) {
		d.closeLocked(now)
	}
	d.cur[k] = struct{}{}
	d.count++
	for d.count > d.max && len(d.closed) > 0 {
		d.count -= len(d.closed[0].keys)
		d.closed = d.closed[1:]
	}
	return true
}

func (d *dedup) hasLocked(k uint64) bool {
	if _, ok := d.cur[k]; ok {
		return true
	}
	for i := len(d.closed) - 1; i >= 0; i-- {
		if _, ok := slices.BinarySearch(d.closed[i].keys, k); ok {
			return true
		}
	}
	return false
}

// closeLocked freezes the current generation into a sorted array.
func (d *dedup) closeLocked(now time.Time) {
	keys := make([]uint64, 0, len(d.cur))
	for k := range d.cur {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	d.closed = append(d.closed, dedupGen{end: now, keys: keys})
	d.cur = map[uint64]struct{}{}
	d.start = now
}

// expireLocked drops generations whose newest entry is older than maxAge.
func (d *dedup) expireLocked(now time.Time) {
	for len(d.closed) > 0 && now.Sub(d.closed[0].end) >= d.maxAge {
		d.count -= len(d.closed[0].keys)
		d.closed = d.closed[1:]
	}
	if len(d.cur) > 0 && now.Sub(d.start) >= d.maxAge+d.span {
		d.count -= len(d.cur) // idle for longer than everything in it may live
		d.cur = map[uint64]struct{}{}
		d.start = now
	}
}

// len returns the number of remembered IDs.
func (d *dedup) len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.count
}

const dedupSnapshotV1 = 1

// snapshot serialises the set: version, then per generation its end time
// (unix ms), a count and the keys.
func (d *dedup) snapshot(now time.Time) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expireLocked(now)
	if len(d.cur) > 0 {
		d.closeLocked(now)
	}
	out := []byte{dedupSnapshotV1}
	for _, g := range d.closed {
		out = binary.BigEndian.AppendUint64(out, uint64(g.end.UnixMilli()))
		out = binary.BigEndian.AppendUint32(out, uint32(len(g.keys)))
		for _, k := range g.keys {
			out = binary.BigEndian.AppendUint64(out, k)
		}
	}
	return out
}

// restore merges a snapshot, skipping generations that have expired.
func (d *dedup) restore(b []byte, now time.Time) error {
	if len(b) == 0 || b[0] != dedupSnapshotV1 {
		return errors.New("bitchat: unknown replay state format")
	}
	b = b[1:]
	var gens []dedupGen
	for len(b) > 0 {
		if len(b) < 12 {
			return errors.New("bitchat: truncated replay state")
		}
		end := time.UnixMilli(int64(binary.BigEndian.Uint64(b)))
		n := int(binary.BigEndian.Uint32(b[8:]))
		b = b[12:]
		if n < 0 || n > len(b)/8 {
			return errors.New("bitchat: truncated replay state")
		}
		keys := make([]uint64, n)
		for i := range keys {
			keys[i] = binary.BigEndian.Uint64(b[i*8:])
		}
		b = b[n*8:]
		if end.After(now) {
			end = now // a clock that moved back must not extend lifetimes
		}
		if now.Sub(end) < d.maxAge && n > 0 {
			slices.Sort(keys)
			gens = append(gens, dedupGen{end: end, keys: keys})
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.cur) > 0 {
		d.closeLocked(now)
	}
	d.closed = append(gens, d.closed...)
	slices.SortStableFunc(d.closed, func(a, b dedupGen) int { return a.end.Compare(b.end) })
	d.count = 0
	for _, g := range d.closed {
		d.count += len(g.keys)
	}
	for d.count > d.max && len(d.closed) > 1 {
		d.count -= len(d.closed[0].keys)
		d.closed = d.closed[1:]
	}
	return nil
}

// ExportReplayState serialises the memory of private messages, files and
// offline envelopes already delivered (8 bytes each). Replay protection for
// those otherwise ends with the process: an envelope recorded off the air
// could be delivered again after a restart for as long as it has not
// expired (up to a day). Save it alongside ExportContacts and restore it
// with ImportReplayState before Start. It holds no secrets and no message
// content.
func (n *Node) ExportReplayState() ([]byte, error) {
	return n.delivered.snapshot(time.Now()), nil
}

// ImportReplayState restores state saved with ExportReplayState.
func (n *Node) ImportReplayState(b []byte) error {
	return n.delivered.restore(b, time.Now())
}
