package bitchat

import "ella.to/bitchat/protocol"

// ActivityKind says what the node did with a packet. Apps show these to
// people who want to see what the mesh is doing ("a copy arrived again and
// was ignored", "passed on for someone else").
type ActivityKind uint8

const (
	// ActivityReceived: a packet arrived that this node had not seen.
	ActivityReceived ActivityKind = iota + 1
	// ActivityDuplicate: another copy of a packet already seen (meshes
	// deliver copies over several paths); it was ignored.
	ActivityDuplicate
	// ActivityRelayed: the packet was passed on to other devices. TTL is
	// the hop budget it left with.
	ActivityRelayed
	// ActivityHopLimit: the packet's hop budget was spent, so it was not
	// passed on any further.
	ActivityHopLimit
	// ActivityRejected: the packet was dropped; Reason says why (unreadable,
	// bad signature, too old, keys changed, …).
	ActivityRejected
	// ActivityHeld: a signed packet is held until its sender's keys are
	// known.
	ActivityHeld
	// ActivityCarried: a sealed envelope was stored for a recipient who is
	// out of reach (this node is a courier).
	ActivityCarried
	// ActivityHandedOver: Count stored envelopes were handed to their
	// recipient.
	ActivityHandedOver
)

// Activity is one thing the node did. From is the packet's sender as
// addressed on the wire (zero when unknown).
type Activity struct {
	Kind   ActivityKind
	Type   protocol.MessageType
	From   PeerID
	TTL    uint8
	Count  int
	Reason string
}

// activity reports a to Config.Activity, if set.
func (n *Node) activity(a Activity) {
	if f := n.cfg.Activity; f != nil {
		f(a)
	}
}

// activityType is the type to report for pkt, and whether to report it at
// all: a message too big for one frame travels as fragments, and is
// reported once, on its first fragment, as the message it carries.
func activityType(pkt *protocol.Packet) (protocol.MessageType, bool) {
	if pkt.Type != protocol.TypeFragment {
		return pkt.Type, true
	}
	f, err := protocol.DecodeFragment(pkt.Payload)
	if err != nil {
		return pkt.Type, true
	}
	return f.OriginalType, f.Index == 0
}

// packetActivity reports kind for pkt (see activityType).
func (n *Node) packetActivity(kind ActivityKind, pkt *protocol.Packet, ttl uint8) {
	if n.cfg.Activity == nil {
		return
	}
	if t, ok := activityType(pkt); ok {
		n.activity(Activity{Kind: kind, Type: t, From: pkt.Sender, TTL: ttl})
	}
}

// reject logs and reports a dropped packet.
func (n *Node) reject(t protocol.MessageType, from PeerID, reason string) {
	n.log.Debug("drop packet", "type", t, "from", from, "reason", reason)
	n.activity(Activity{Kind: ActivityRejected, Type: t, From: from, Reason: reason})
}
