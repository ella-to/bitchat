package bitchat

import "ella.to/bitchat/protocol"

// Wire addresses vs identities.
//
// Every peer has a stable identity ID (first 8 bytes of its key
// fingerprint). Packets carry *addresses* in their sender/recipient
// fields. Normally address == identity, but nodes in privacy mode use
// rotating ephemeral addresses (see privacy.go). The node keeps peers,
// sessions and events keyed by identity and translates at the edges:
//
//	inbound:  resolveLocked(pkt.Sender)  address  -> identity
//	outbound: addressOfLocked(id)        identity -> current address

type addrState struct {
	cur, prev PeerID // prev stays valid for one epoch after a rotation
}

// curAddr is the address we put in the sender field right now.
func (n *Node) curAddr() PeerID {
	if a := n.addr.Load(); a != nil {
		return a.cur
	}
	return n.me
}

func (n *Node) setAddr(cur, prev PeerID) { n.addr.Store(&addrState{cur: cur, prev: prev}) }

// isOwnAddr reports whether a is (or recently was) one of our addresses.
func (n *Node) isOwnAddr(a PeerID) bool {
	if a == n.me {
		return true
	}
	if s := n.addr.Load(); s != nil {
		return a == s.cur || (a == s.prev && !s.prev.IsZero())
	}
	return false
}

// isForMe reports whether pkt is addressed to us under any of our addresses.
func (n *Node) isForMe(pkt *protocol.Packet) bool {
	return pkt.Recipient != nil && n.isOwnAddr(*pkt.Recipient)
}

// resolveLocked maps a wire address to a stable identity ID. An address
// that is itself a known identity (we hold its keys, and the ID is their
// hash) always resolves to itself: no alias can redirect it.
func (n *Node) resolveLocked(a PeerID) PeerID {
	if p := n.peers[a]; p != nil && p.pub != nil {
		return a
	}
	if id, ok := n.aliases[a]; ok {
		return id
	}
	return a
}

// addressOfLocked maps an identity to the address it currently uses.
func (n *Node) addressOfLocked(id PeerID) PeerID {
	if p := n.peers[id]; p != nil && !p.addr.IsZero() {
		return p.addr
	}
	return id
}

// bindAliasLocked records that wire address a belongs to identity id.
func (n *Node) bindAliasLocked(a, id PeerID) {
	if a == id {
		return
	}
	if p := n.peers[a]; p != nil && p.pub != nil {
		return // a is an identity, never an alias
	}
	n.aliases[a] = id
	if p := n.peers[id]; p != nil {
		if !p.addr.IsZero() && p.addr != a {
			// Keep the previous alias for in-flight packets; it is pruned
			// when the peer rotates again.
			for old, oid := range n.aliases {
				if oid == id && old != a && old != p.addr {
					delete(n.aliases, old)
				}
			}
		}
		p.addr = a
	}
}
