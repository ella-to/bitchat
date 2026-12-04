package bitchat

import (
	mrand "math/rand/v2"
	"sort"
	"sync"
	"time"

	"ella.to/bitchat/protocol"
)

// Gossip sync.
//
// Nodes keep recent broadcast packets (public, channel and group messages,
// plus each peer's latest announce) in a bounded store. Periodically, and
// whenever a link comes up, a node sends each neighbour a TypeRequestSync
// packet holding a Golomb-coded set of the frame IDs it has. The neighbour
// answers on that link only, with TTL 1 (never relayed further), sending the
// stored frames missing from the filter. Packets therefore spread
// epidemically to nodes that were out of range when they were flooded.

const (
	syncRespInterval  = 5 * time.Second // per-link rate limit for answering
	syncMaxRespItems  = 200
	syncMaxRespBytes  = 256 * 1024
	syncFirstReqDelay = 1500 * time.Millisecond
)

type syncItem struct {
	id     [16]byte
	frame  []byte // complete, unfragmented frame
	typ    protocol.MessageType
	sender PeerID
	ts     uint64
}

type syncStore struct {
	mu       sync.Mutex
	items    map[[16]byte]*syncItem
	announce map[PeerID][16]byte // latest announce per sender
	max      int
	window   time.Duration
}

func newSyncStore(max int, window time.Duration) *syncStore {
	return &syncStore{items: map[[16]byte]*syncItem{}, announce: map[PeerID][16]byte{}, max: max, window: window}
}

// syncable reports whether a packet type is kept for gossip sync.
func syncable(t protocol.MessageType) bool {
	switch t {
	case protocol.TypeMessage, protocol.TypeAnnounce, protocol.TypeChannelMessage, protocol.TypeGroupMessage:
		return true
	}
	return false
}

func (s *syncStore) add(pkt *protocol.Packet, frame []byte) {
	if !syncable(pkt.Type) || pkt.Recipient != nil {
		return
	}
	id := protocol.FrameID(frame)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[id]; ok {
		return
	}
	if pkt.Type == protocol.TypeAnnounce {
		if old, ok := s.announce[pkt.Sender]; ok {
			if o := s.items[old]; o != nil && o.ts >= pkt.Timestamp {
				return
			}
			delete(s.items, old)
		}
		s.announce[pkt.Sender] = id
	}
	s.items[id] = &syncItem{id: id, frame: append([]byte(nil), frame...), typ: pkt.Type, sender: pkt.Sender, ts: pkt.Timestamp}
	s.trimLocked()
}

func (s *syncStore) trimLocked() {
	cutoff := uint64(time.Now().Add(-s.window).UnixMilli())
	for id, it := range s.items {
		if it.ts < cutoff {
			s.removeLocked(id, it)
		}
	}
	if len(s.items) <= s.max {
		return
	}
	all := make([]*syncItem, 0, len(s.items))
	for _, it := range s.items {
		all = append(all, it)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
	for _, it := range all[:len(all)-s.max] {
		s.removeLocked(it.id, it)
	}
}

func (s *syncStore) removeLocked(id [16]byte, it *syncItem) {
	delete(s.items, id)
	if it.typ == protocol.TypeAnnounce && s.announce[it.sender] == id {
		delete(s.announce, it.sender)
	}
}

func (s *syncStore) filter() *protocol.GCS {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trimLocked()
	ids := make([][16]byte, 0, len(s.items))
	for id := range s.items {
		ids = append(ids, id)
	}
	return protocol.BuildGCS(ids, protocol.DefaultGCSP)
}

// missing returns stored frames not in g, within limits.
func (s *syncStore) missing(g *protocol.GCS) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trimLocked()
	var items []*syncItem
	for id, it := range s.items {
		if !g.Contains(id) {
			items = append(items, it)
		}
	}
	// Announces first (receivers need the keys to verify the messages that
	// follow), then newest first.
	sort.Slice(items, func(i, j int) bool {
		ai, aj := items[i].typ == protocol.TypeAnnounce, items[j].typ == protocol.TypeAnnounce
		if ai != aj {
			return ai
		}
		return items[i].ts > items[j].ts
	})
	var out [][]byte
	size := 0
	for _, it := range items {
		if len(out) >= syncMaxRespItems || size+len(it.frame) > syncMaxRespBytes {
			break
		}
		out = append(out, it.frame)
		size += len(it.frame)
	}
	return out
}

func (s *syncStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

// requestSync sends our filter on one link (or all links).
func (n *Node) requestSync(only *linkKey) {
	if n.cfg.SyncInterval < 0 {
		return
	}
	pkt := &protocol.Packet{
		Type:      protocol.TypeRequestSync,
		TTL:       1,
		Timestamp: nowMillis(),
		Sender:    n.curAddr(),
		Payload:   n.syncs.filter().Encode(),
	}
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return
	}
	n.mu.Lock()
	var outs []outFrame
	for k := range n.links {
		if only != nil && k != *only {
			continue
		}
		for _, f := range frames {
			outs = append(outs, outFrame{k, f})
		}
	}
	n.mu.Unlock()
	n.transmit(outs)
}

// handleRequestSync answers a neighbour's filter on the link it came from.
func (n *Node) handleRequestSync(pkt *protocol.Packet, ingress linkKey) {
	if n.cfg.SyncInterval < 0 {
		return
	}
	n.mu.Lock()
	if time.Since(n.lastSyncResp[ingress]) < syncRespInterval {
		n.mu.Unlock()
		return
	}
	n.lastSyncResp[ingress] = time.Now()
	n.mu.Unlock()

	g, err := protocol.DecodeGCS(pkt.Payload)
	if err != nil {
		return
	}
	var outs []outFrame
	for _, frame := range n.syncs.missing(g) {
		for _, f := range n.localFrames(frame) {
			outs = append(outs, outFrame{ingress, f})
		}
	}
	if len(outs) > 0 {
		n.log.Debug("sync response", "frames", len(outs))
	}
	n.transmit(outs)
}

// localFrames returns a stored frame as one-hop (TTL 1) frames, fragmented
// if necessary. The frame ID is TTL-invariant, so receivers deduplicate.
func (n *Node) localFrames(frame []byte) [][]byte {
	if len(frame) <= n.cfg.MaxFrameSize {
		return [][]byte{protocol.WithTTL(frame, 1)}
	}
	pkt, err := protocol.Decode(frame)
	if err != nil {
		return nil
	}
	pkt.TTL = 1
	frags, err := protocol.Split(pkt, frame, n.cfg.FragmentChunk)
	if err != nil {
		return nil
	}
	out := make([][]byte, 0, len(frags))
	for _, f := range frags {
		if b, err := f.Marshal(); err == nil {
			out = append(out, b)
		}
	}
	return out
}

func (n *Node) syncLoopTick(now time.Time) {
	if n.cfg.SyncInterval < 0 {
		return
	}
	n.mu.Lock()
	due := now.After(n.nextSync) && len(n.links) > 0
	if due {
		n.nextSync = now.Add(n.jittered(n.cfg.SyncInterval))
	}
	n.mu.Unlock()
	if due {
		n.requestSync(nil)
	}
}

func (n *Node) scheduleLinkSync(k linkKey) {
	if n.cfg.SyncInterval < 0 {
		return
	}
	d := syncFirstReqDelay + time.Duration(mrand.N(500))*time.Millisecond
	time.AfterFunc(d, func() {
		select {
		case <-n.stop:
		default:
			n.requestSync(&k)
		}
	})
}
