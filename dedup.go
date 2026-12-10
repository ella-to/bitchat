package bitchat

import (
	"crypto/sha256"
	"sync"
	"time"

	"ella.to/bitchat/protocol"
)

// dedup is a bounded, time-limited set of frame IDs used to drop packets
// already seen (flooding delivers each packet many times).
type dedup struct {
	mu     sync.Mutex
	seen   map[[16]byte]time.Time
	order  []dedupEntry // insertion order, oldest first
	maxAge time.Duration
	max    int
}

type dedupEntry struct {
	id [16]byte
	t  time.Time
}

func newDedup(max int, maxAge time.Duration) *dedup {
	return &dedup{seen: make(map[[16]byte]time.Time, max), max: max, maxAge: maxAge}
}

// firstDelivery reports whether a private message/file ID from a sender is
// new. Messages can legitimately arrive twice (a routed send retried by
// flooding, or a courier copy), so receivers deduplicate by message ID.
func (n *Node) firstDelivery(from PeerID, msgID string) bool {
	h := sha256.Sum256(append(from[:], msgID...))
	var k [16]byte
	copy(k[:], h[:])
	return n.delivered.add(k, time.Now())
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
	if t, ok := d.seen[id]; ok && now.Sub(t) < d.maxAge {
		return false
	}
	d.seen[id] = now
	d.order = append(d.order, dedupEntry{id, now})
	for len(d.order) > 0 {
		head := d.order[0]
		if len(d.order) <= d.max && now.Sub(head.t) < d.maxAge {
			break
		}
		if t, ok := d.seen[head.id]; ok && t.Equal(head.t) {
			delete(d.seen, head.id)
		}
		d.order = d.order[1:]
	}
	return true
}
