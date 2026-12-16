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
// plus each peer's latest announce) in a bounded store, each with the TTL
// it arrived with (its remaining hop budget). Periodically, and whenever a
// link comes up, a node sends each neighbour a TypeRequestSync packet
// holding a Golomb-coded set of the frame IDs it has. The neighbour answers
// on that link only with TypeSyncData packets (never relayed), each
// carrying one stored frame missing from the filter with its TTL lowered by
// the hop it just made. Frames whose hop budget is spent are not served.
// Packets therefore spread epidemically to nodes that were out of range
// when they were flooded, but never further than their originator's TTL.

const (
	syncRespInterval  = 5 * time.Second // per-link rate limit for answering
	syncMaxRespItems  = 200
	syncMaxRespBytes  = 256 * 1024
	syncFirstReqDelay = 1500 * time.Millisecond
	syncHubReqDelay   = 150 * time.Millisecond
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
	maxBytes int
	bytes    int
	window   time.Duration
}

func newSyncStore(max, maxBytes int, window time.Duration) *syncStore {
	return &syncStore{items: map[[16]byte]*syncItem{}, announce: map[PeerID][16]byte{}, max: max, maxBytes: maxBytes, window: window}
}

// syncable reports whether a packet type is kept for gossip sync.
func syncable(t protocol.MessageType) bool {
	switch t {
	case protocol.TypeMessage, protocol.TypeAnnounce, protocol.TypeChannelMessage, protocol.TypeGroupMessage,
		protocol.TypeGroupFile, protocol.TypeChannelFile:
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
	if len(frame) > s.maxBytes {
		return
	}
	s.items[id] = &syncItem{id: id, frame: append([]byte(nil), frame...), typ: pkt.Type, sender: pkt.Sender, ts: pkt.Timestamp}
	s.bytes += len(frame)
	s.trimLocked()
}

func (s *syncStore) trimLocked() {
	cutoff := uint64(time.Now().Add(-s.window).UnixMilli())
	for id, it := range s.items {
		if it.ts < cutoff {
			s.removeLocked(id, it)
		}
	}
	if len(s.items) <= s.max && s.bytes <= s.maxBytes {
		return
	}
	all := make([]*syncItem, 0, len(s.items))
	for _, it := range s.items {
		all = append(all, it)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
	for _, it := range all {
		if len(s.items) <= s.max && s.bytes <= s.maxBytes {
			break
		}
		s.removeLocked(it.id, it)
	}
}

func (s *syncStore) removeLocked(id [16]byte, it *syncItem) {
	delete(s.items, id)
	s.bytes -= len(it.frame)
	if it.typ == protocol.TypeAnnounce && s.announce[it.sender] == id {
		delete(s.announce, it.sender)
	}
}

// filter describes what is stored, so that a neighbour sends the rest.
// Announces of senders that leaveOut reports (nil: none) are left out, to
// get them again.
func (s *syncStore) filter(leaveOut func(PeerID) bool) *protocol.GCS {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trimLocked()
	ids := make([][16]byte, 0, len(s.items))
	for id, it := range s.items {
		if leaveOut != nil && it.typ == protocol.TypeAnnounce && leaveOut(it.sender) {
			continue
		}
		ids = append(ids, id)
	}
	return protocol.BuildGCS(ids, protocol.DefaultGCSP)
}

// missing returns stored frames not in g, within limits, as they should
// be served one hop further: with TTL-1 (transparent nodes: TTL unchanged),
// skipping frames that cannot travel another hop.
func (s *syncStore) missing(g *protocol.GCS, transparent bool) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trimLocked()
	var items []*syncItem
	for id, it := range s.items {
		ttl := protocol.FrameTTL(it.frame)
		if transparent && ttl < 1 || !transparent && ttl <= 1 {
			continue
		}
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
		if len(out) >= syncMaxRespItems {
			break
		}
		// An item bigger than the answer budget goes alone, first; others
		// that do not fit wait for the next round.
		if len(out) > 0 && size+len(it.frame) > syncMaxRespBytes {
			continue
		}
		f := it.frame
		if !transparent {
			f = protocol.WithTTL(f, protocol.FrameTTL(f)-1)
		}
		out = append(out, f)
		size += len(f)
	}
	return out
}

func (s *syncStore) size() (items, bytes int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items), s.bytes
}

// requestSync sends our filter on one link (or all links).
func (n *Node) requestSync(only *linkKey) {
	if n.cfg.SyncInterval < 0 {
		return
	}
	// A relay's answer also tells who is there: ask a new one for the
	// announces of everyone not heard on it, also those known from elsewhere.
	var leaveOut func(PeerID) bool
	if only != nil {
		n.mu.Lock()
		if n.isHubLinkLocked(*only) {
			here := map[PeerID]bool{}
			for id, p := range n.peers {
				if _, ok := p.heard[*only]; ok {
					here[id] = true
				}
			}
			leaveOut = func(id PeerID) bool { return id != n.me && !here[id] }
		}
		n.mu.Unlock()
	}
	pkt := &protocol.Packet{
		Type:      protocol.TypeRequestSync,
		TTL:       1,
		Timestamp: nowMillis(),
		Sender:    n.curAddr(),
		Payload:   n.syncs.filter(leaveOut).Encode(),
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
			outs = append(outs, outFrame{key: k, frame: f})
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
	for _, frame := range n.syncs.missing(g, n.cfg.Transparent) {
		for _, f := range n.syncDataFrames(frame) {
			outs = append(outs, outFrame{key: ingress, frame: f})
		}
	}
	if len(outs) > 0 {
		n.log.Debug("sync response", "frames", len(outs))
	}
	n.transmit(outs)
}

// syncDataFrames wraps a stored frame in a one-hop TypeSyncData packet,
// fragmented if necessary. The inner frame keeps its ID (it is
// TTL-invariant), so receivers deduplicate it.
func (n *Node) syncDataFrames(frame []byte) [][]byte {
	pkt := &protocol.Packet{
		Type:      protocol.TypeSyncData,
		TTL:       1,
		Timestamp: nowMillis(),
		Sender:    n.curAddr(),
		Payload:   frame,
	}
	b, err := pkt.Marshal()
	if err != nil {
		return nil
	}
	if len(b) <= n.cfg.MaxFrameSize {
		return [][]byte{b}
	}
	frags, err := protocol.Split(pkt, b, n.cfg.FragmentChunk)
	if err != nil {
		return nil
	}
	out := make([][]byte, 0, len(frags))
	for _, f := range frags {
		if fb, err := f.Marshal(); err == nil {
			out = append(out, fb)
		}
	}
	return out
}

// handleSyncData processes a frame a neighbour served from its sync store
// as if it had just arrived over the air with the TTL it carries, except
// that it is not relayed live (it is passed on through sync only).
func (n *Node) handleSyncData(pkt *protocol.Packet, ingress linkKey) {
	frame := pkt.Payload
	inner, err := protocol.Decode(frame)
	if err != nil {
		return
	}
	switch inner.Type {
	case protocol.TypeSyncData, protocol.TypeRequestSync, protocol.TypeFragment:
		return
	}
	if !syncable(inner.Type) || inner.Recipient != nil || n.refused(inner) {
		return
	}
	now := time.Now()
	if inner.Type == protocol.TypeAnnounce && now.Sub(time.UnixMilli(int64(inner.Timestamp))) <= n.cfg.PeerTimeout {
		n.heard(inner, ingress, now) // a relay passes it on as it came: its sender is there
	}
	if !n.seen.add(protocol.FrameID(frame), now) || n.isOwnAddr(inner.Sender) || !n.timestampOK(inner.Timestamp, now) {
		return
	}
	n.handle(inner, ingress, inner.TTL, frame)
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
	d := syncFirstReqDelay
	n.mu.Lock()
	if n.isHubLinkLocked(k) {
		d = syncHubReqDelay // who is online is behind the answer, and it is one link
	}
	n.mu.Unlock()
	d += time.Duration(mrand.N(int64(d / 3)))
	time.AfterFunc(d, func() {
		select {
		case <-n.stop:
		default:
			n.requestSync(&k)
		}
	})
}
