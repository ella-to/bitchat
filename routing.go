package bitchat

import (
	"slices"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
)

// Source routing.
//
// Announces carry each node's direct neighbours (signed). A sender builds a
// graph from edges confirmed by both endpoints, finds the shortest path to
// the recipient (BFS) and writes the intermediate hops into the packet's
// route field. Relays forward a routed packet only to the next hop instead
// of flooding it. If a routed private message is not acknowledged in time,
// the sender suppresses routing to that peer for a while and resends by
// flooding (receivers drop the duplicate by message ID).

const (
	maxRouteHops          = 4 // intermediate hops
	routeConfirmWindow    = 10 * time.Second
	routeSuppressDuration = 60 * time.Second
)

type routedSend struct {
	to     PeerID
	t      protocol.NoisePayloadType
	data   []byte
	sentAt time.Time
}

// neighborsLocked returns identity IDs of our live direct neighbours.
func (n *Node) neighborsLocked() []PeerID {
	var out []PeerID
	for _, p := range n.peers {
		if p.online && p.direct != nil {
			if _, ok := n.links[*p.direct]; ok {
				out = append(out, p.id)
			}
		}
	}
	return out
}

// heard notes that a packet of a neighbour came straight from it on this
// link: it still has the TTL the neighbour sends with.
func (n *Node) heard(pkt *protocol.Packet, ingress linkKey, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.links[ingress]; !ok {
		return
	}
	if p := n.peers[n.resolveLocked(pkt.Sender)]; p != nil && p.online && pkt.TTL == p.originTTL {
		p.heardOn(ingress, now)
	}
}

func (p *peer) heardOn(k linkKey, now time.Time) {
	if p.heard == nil {
		p.heard = map[linkKey]time.Time{}
	}
	p.heard[k] = now
}

// linksToLocked returns the links that reach a direct neighbour, or none.
//
// Hearing a neighbour on a link does not prove that it hears us there: a
// phone may receive on the local network without being allowed to send, and
// a Wi-Fi may pass multicast one way only. Nothing on the link itself
// tells, and the announce that decides p.direct comes in first on the
// fastest one. So a copy also goes out on every other transport the
// neighbour is heard on (the receiver drops duplicates), but on one link of
// each: two Bluetooth phones usually hold two links, over one radio.
func (n *Node) linksToLocked(p *peer, ingress *linkKey) []linkKey {
	if p == nil || p.direct == nil {
		return nil
	}
	usable := func(k linkKey) bool {
		l, ok := n.links[k]
		return ok && (ingress == nil || *ingress != k || l.info.Shared)
	}
	var out []linkKey
	if usable(*p.direct) {
		out = append(out, *p.direct)
	}
	best := map[transport.Transport]linkKey{}
	for k, at := range p.heard {
		if k.t == p.direct.t && len(out) > 0 || !usable(k) || time.Since(at) > n.cfg.PeerTimeout {
			continue
		}
		if b, ok := best[k.t]; !ok || at.After(p.heard[b]) {
			best[k.t] = k
		}
	}
	for _, k := range best {
		out = append(out, k)
	}
	return out
}

// pathLocked returns the identities of intermediate hops on the shortest
// confirmed path to identity to, or nil.
func (n *Node) pathLocked(to PeerID) []PeerID {
	lists := map[PeerID]map[PeerID]bool{n.me: {}}
	for _, id := range n.neighborsLocked() {
		lists[n.me][id] = true
	}
	for id, p := range n.peers {
		if !p.online || len(p.neighbors) == 0 {
			continue
		}
		m := make(map[PeerID]bool, len(p.neighbors))
		for _, nb := range p.neighbors {
			nid := n.resolveLocked(nb)
			if nid == n.curAddr() {
				nid = n.me
			}
			m[nid] = true
		}
		lists[id] = m
	}
	// An edge a-b exists if both list each other. Our own list is
	// authoritative for edges touching us.
	adjacent := func(a, b PeerID) bool {
		if a == n.me {
			return lists[a][b]
		}
		if b == n.me {
			return lists[b][a]
		}
		return lists[a][b] && lists[b][a]
	}

	prev := map[PeerID]PeerID{n.me: n.me}
	queue := []PeerID{n.me}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == to {
			break
		}
		for nb := range lists[cur] {
			if _, seen := prev[nb]; seen || !adjacent(cur, nb) {
				continue
			}
			prev[nb] = cur
			queue = append(queue, nb)
		}
	}
	if _, ok := prev[to]; !ok {
		return nil
	}
	var hops []PeerID
	for cur := prev[to]; cur != n.me; cur = prev[cur] {
		hops = append([]PeerID{cur}, hops...)
	}
	if len(hops) == 0 || len(hops) > maxRouteHops {
		return nil
	}
	return hops
}

// directedFramesLocked encodes and routes a packet addressed to identity
// to, using a source route when one is known. ack, if non-nil, is tracked
// so an unacknowledged routed send falls back to flooding.
func (n *Node) directedFramesLocked(pkt *protocol.Packet, to PeerID, ack *routedAck) ([]outFrame, error) {
	if until, ok := n.routeSuppressed[to]; ok && time.Now().Before(until) {
		return n.framesLocked(pkt)
	}
	hops := n.pathLocked(to)
	if hops == nil {
		return n.framesLocked(pkt)
	}
	links := n.linksToLocked(n.peers[hops[0]], nil)
	if len(links) == 0 {
		return n.framesLocked(pkt)
	}
	pkt.Route = make([]PeerID, len(hops))
	for i, h := range hops {
		pkt.Route[i] = n.addressOfLocked(h)
	}
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return nil, err
	}
	outs := make([]outFrame, 0, len(frames)*len(links))
	for _, f := range frames {
		for _, k := range links {
			outs = append(outs, outFrame{key: k, frame: f})
		}
	}
	if ack != nil && ack.msgID != "" {
		n.routedAcks[ack.msgID] = &routedSend{to: to, t: ack.t, data: ack.data, sentAt: time.Now()}
	}
	return outs, nil
}

type routedAck struct {
	msgID string
	t     protocol.NoisePayloadType
	data  []byte
}

// confirmDelivery is called when a delivery receipt arrives.
func (n *Node) confirmDelivery(msgID string) {
	n.mu.Lock()
	delete(n.routedAcks, msgID)
	delete(n.deliveries, msgID)
	n.mu.Unlock()
}

// expireRoutesLocked resends unacknowledged routed messages by flooding.
func (n *Node) expireRoutesLocked(now time.Time) []outFrame {
	var outs []outFrame
	for id, r := range n.routedAcks {
		if now.Sub(r.sentAt) < routeConfirmWindow {
			continue
		}
		delete(n.routedAcks, id)
		n.routeSuppressed[r.to] = now.Add(routeSuppressDuration)
		if s := n.sessions[r.to]; s != nil && s.sess != nil {
			more, err := n.encryptedFramesLocked(r.to, s.sess, r.t, r.data, "")
			if err == nil {
				outs = append(outs, more...)
			}
		}
	}
	for id, until := range n.routeSuppressed {
		if now.After(until) {
			delete(n.routeSuppressed, id)
		}
	}
	return outs
}

// routedNextHopLocked decides where a relayed source-routed packet goes.
// It returns none if we must not relay it (we are not on its route or the
// next hop is unreachable).
func (n *Node) routedNextHopLocked(pkt *protocol.Packet, ingress linkKey) []linkKey {
	idx := -1
	for i, h := range pkt.Route {
		if n.isOwnAddr(h) {
			idx = i
			break
		}
	}
	if idx < 0 {
		if n.cfg.Transparent {
			return n.transparentNextHopLocked(pkt, ingress)
		}
		return nil
	}
	next := *pkt.Recipient
	if idx+1 < len(pkt.Route) {
		next = pkt.Route[idx+1]
	}
	return n.linksToLocked(n.peers[n.resolveLocked(next)], &ingress)
}

// transparentNextHopLocked forwards a source-routed packet through a
// transparent node, which senders do not list in routes (it is invisible to
// them): the packet goes to the furthest hop along the route (or the
// recipient) that is our direct neighbour.
func (n *Node) transparentNextHopLocked(pkt *protocol.Packet, ingress linkKey) []linkKey {
	hops := append(slices.Clone(pkt.Route), *pkt.Recipient)
	for i := len(hops) - 1; i >= 0; i-- {
		if ks := n.linksToLocked(n.peers[n.resolveLocked(hops[i])], &ingress); len(ks) > 0 {
			return ks
		}
	}
	return nil
}
