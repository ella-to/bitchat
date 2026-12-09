package bitchat

// SyncResult tells what SyncNow reached.
type SyncResult struct {
	// Links is how many neighbours were asked, over every transport
	// (Bluetooth, the local network, each relay).
	Links int
	// Handed is how many carried envelopes went to recipients in reach.
	Handed int
}

// SyncNow does at once what otherwise waits for the next round: it
// announces this node on every link (neighbours that carry sealed messages
// for it hand them over), asks every neighbour for the broadcast and group
// messages it lacks (each answers on its link, and asks back, so this
// node's messages spread the same way), and hands the envelopes it carries
// to recipients now in reach. Apps call it for a "Sync" button.
func (n *Node) SyncNow() SyncResult {
	var r SyncResult
	n.mu.Lock()
	r.Links = len(n.links)
	started := n.started && !n.closed
	n.mu.Unlock()
	if !started || r.Links == 0 {
		return r
	}
	n.announce(nil)
	n.requestSync(nil)
	if n.couriers != nil {
		before := n.Stats().CourierEnvelopes
		for _, p := range n.Peers() {
			if p.Online && !p.Anonymous {
				n.courierFlush(p.ID)
			}
		}
		r.Handed = before - n.Stats().CourierEnvelopes
	}
	return r
}
