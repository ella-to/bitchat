package bitchat

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
)

// Which ways a message goes.
//
// A node may reach a peer over several transports: a radio, the local
// network, a relay or two. Hearing the peer on one of them lately does not
// say that it still hears us there: someone who lost the internet a minute
// ago looks reachable through the relay until PeerTimeout, while sitting in
// Bluetooth range. So a private message is followed until its receipt
// comes, and goes out on more ways while it does not (Routes). Copies do no
// harm: receivers keep one, by its ID.

// RouteMode says how the ways to a peer are used.
type RouteMode uint8

const (
	// RouteKnown sends once, over the links the peer was heard on lately
	// (everywhere if there are none).
	RouteKnown RouteMode = iota
	// RouteEverywhere sends over every transport at once, also those the
	// peer was not heard on: the surest and quickest, for the most traffic.
	RouteEverywhere
	// RouteInOrder sends over the first transport of Routes.Order that the
	// peer was heard on, over the next one if no receipt comes, and so on;
	// then over everything.
	RouteInOrder
)

// Routes is how private messages find their way. In the last two modes, a
// message without a receipt after all that is also left, sealed, with
// couriers, if the peer gave us an offline key (see offline.go).
type Routes struct {
	Mode RouteMode
	// Order has the names of transports (transport.Transport.Name), the
	// preferred first. Those it does not name come last. Files in parts take
	// one way: the first of these that works with RouteInOrder, else the
	// quickest.
	Order []string
}

const (
	// deliveryPatience is how long a receipt may take before a message goes
	// another way.
	deliveryPatience = 3 * time.Second
	maxDeliveries    = 256
)

// delivery is a message that waits for its receipt.
type delivery struct {
	to    PeerID
	data  []byte
	tried map[transport.Transport]bool
	all   bool // it went everywhere
	next  time.Time
}

// mark names the message that a frame carries, for Sent.
type mark struct {
	to PeerID
	id string
}

func marked(outs []outFrame, to PeerID, msgID string) []outFrame {
	if msgID != "" {
		m := &mark{to, msgID}
		for i := range outs {
			outs[i].of = m
		}
	}
	return outs
}

// Routes returns how private messages find their way.
func (n *Node) Routes() Routes {
	n.mu.Lock()
	defer n.mu.Unlock()
	return Routes{Mode: n.routes.Mode, Order: slices.Clone(n.routes.Order)}
}

// SetRoutes changes how private messages find their way, from now on.
func (n *Node) SetRoutes(r Routes) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.routes = Routes{Mode: r.Mode, Order: slices.Clone(r.Order)}
}

// rankLocked is a transport's place in the order.
func (n *Node) rankLocked(t transport.Transport) int {
	if i := slices.Index(n.routes.Order, t.Name()); i >= 0 {
		return i
	}
	return len(n.routes.Order)
}

func (n *Node) byRankLocked(ks []linkKey) []linkKey {
	slices.SortStableFunc(ks, func(a, b linkKey) int { return cmp.Compare(n.rankLocked(a.t), n.rankLocked(b.t)) })
	return ks
}

// everyWayLocked is one link of each transport that the peer was heard on,
// and all the links of the others.
func (n *Node) everyWayLocked(to PeerID) []linkKey {
	out := n.linksToLocked(n.peers[to], nil)
	heard := map[transport.Transport]bool{}
	for _, k := range out {
		heard[k.t] = true
	}
	for k := range n.links {
		if !heard[k.t] {
			out = append(out, k)
		}
	}
	return n.byRankLocked(out)
}

func (n *Node) allLinksLocked() []linkKey {
	return n.byRankLocked(slices.Collect(maps.Keys(n.links)))
}

// sealOnLocked encrypts a session payload and puts it on the given links.
func (n *Node) sealOnLocked(to PeerID, sess *noise.Session, t protocol.NoisePayloadType, data []byte, links []linkKey) ([]outFrame, error) {
	wire := n.addressOfLocked(to)
	ts := nowMillis()
	ct, err := sess.Encrypt(associatedData(n.curAddr(), wire, ts), protocol.EncodeNoisePayload(t, data))
	if err != nil {
		return nil, err
	}
	pkt, err := n.newPacketAt(protocol.TypeNoiseEncrypted, &wire, ct, false, ts)
	if err != nil {
		return nil, err
	}
	return n.putOnLocked(pkt, links)
}

func (n *Node) putOnLocked(pkt *protocol.Packet, links []linkKey) ([]outFrame, error) {
	frames, err := n.encodeOwn(pkt)
	if err != nil {
		return nil, err
	}
	outs := make([]outFrame, 0, len(frames)*len(links))
	for _, k := range links {
		for _, f := range frames {
			outs = append(outs, outFrame{key: k, frame: f})
		}
	}
	return outs, nil
}

// deliverLocked sends a private message by n.routes, and follows it.
func (n *Node) deliverLocked(to PeerID, sess *noise.Session, data []byte, msgID string) ([]outFrame, error) {
	d := &delivery{to: to, data: data, tried: map[transport.Transport]bool{}}
	outs, err := n.sealOnLocked(to, sess, protocol.NoisePrivateMessage, data, n.nextWayLocked(d))
	if err != nil {
		return nil, err
	}
	d.next = time.Now().Add(deliveryPatience)
	if _, again := n.deliveries[msgID]; again || len(n.deliveries) < maxDeliveries {
		n.deliveries[msgID] = d
	}
	return marked(outs, to, msgID), nil
}

// nextWayLocked is where a message goes next, and notes that it did.
func (n *Node) nextWayLocked(d *delivery) []linkKey {
	if n.routes.Mode == RouteInOrder && !d.all {
		for _, k := range n.byRankLocked(n.linksToLocked(n.peers[d.to], nil)) {
			if !d.tried[k.t] {
				d.tried[k.t] = true
				return []linkKey{k}
			}
		}
	}
	if d.all {
		return n.allLinksLocked()
	}
	d.all = true
	return n.everyWayLocked(d.to)
}

// expireDeliveriesLocked sends messages whose receipt is overdue another
// way, and at last leaves them with couriers too.
func (n *Node) expireDeliveriesLocked(now time.Time) []outFrame {
	var outs []outFrame
	for id, d := range n.deliveries {
		if now.Before(d.next) {
			continue
		}
		last := d.all
		if s := n.sessions[d.to]; s != nil && s.sess != nil {
			more, err := n.sealOnLocked(d.to, s.sess, protocol.NoisePrivateMessage, d.data, n.nextWayLocked(d))
			if err == nil {
				outs = append(outs, marked(more, d.to, id)...)
			}
		} else {
			last = true // it left, and its session with it
		}
		if last {
			delete(n.deliveries, id)
			if n.canCourierLocked(d.to, protocol.NoisePrivateMessage) {
				if more, err := n.courierDepositLocked(d.to, protocol.NoisePrivateMessage, d.data); err == nil {
					outs = append(outs, marked(more, d.to, id)...)
				}
			}
			continue
		}
		d.next = now.Add(deliveryPatience)
	}
	return outs
}

// depositFramesLocked puts an envelope for couriers on the links. A peer
// that does not answer may still look like a neighbour on one of them: the
// couriers are on the others.
func (n *Node) depositFramesLocked(pkt *protocol.Packet) ([]outFrame, error) {
	if n.routes.Mode == RouteKnown {
		return n.framesLocked(pkt)
	}
	return n.putOnLocked(pkt, n.allLinksLocked())
}

// bestLinkLocked is the link for much data among ks, of those that a ping
// proved to work: the quickest, or the first in order.
func (n *Node) bestLinkLocked(p *peer, ks []linkKey, now time.Time) (linkKey, bool) {
	if n.routes.Mode == RouteInOrder {
		for _, k := range n.byRankLocked(slices.Clone(ks)) {
			if best, ok := p.provenLink([]linkKey{k}, now); ok {
				return best, true
			}
		}
		return linkKey{}, false
	}
	return p.provenLink(ks, now)
}

// ---------------------------------------------------------------------------
// who is in reach

// Reach counts the peers that are online. Relays are not among them.
type Reach struct {
	People int
	// By is how many are heard on each transport (its name): someone heard
	// on two counts for both. Transports without anyone are left out.
	By map[string]int
	// Further is how many are in reach only through other peers.
	Further int
}

// Reach returns who is in reach, and over what.
func (n *Node) Reach() Reach {
	r := Reach{By: map[string]int{}}
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, p := range n.peers {
		if !p.online || p.caps&protocol.CapRelay != 0 {
			continue
		}
		r.People++
		on := map[transport.Transport]bool{}
		if p.direct != nil && n.links[*p.direct] != nil {
			on[p.direct.t] = true
		}
		for k, at := range p.heard {
			if n.links[k] != nil && now.Sub(at) <= n.cfg.PeerTimeout {
				on[k.t] = true
			}
		}
		for t := range on {
			r.By[t.Name()]++
		}
		if len(on) == 0 {
			r.Further++
		}
	}
	return r
}
