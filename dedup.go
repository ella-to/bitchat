package bitchat

import (
	"sync"
	"time"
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
