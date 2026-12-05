package bitchat

// Stats is a snapshot of node internals (for dashboards and relays).
type Stats struct {
	Links            int
	Peers            int
	OnlinePeers      int
	Sessions         int
	Groups           int
	Contacts         int
	SyncItems        int
	SyncBytes        int
	CourierEnvelopes int
	CourierBytes     int
}

// Stats returns current counters.
func (n *Node) Stats() Stats {
	n.mu.Lock()
	s := Stats{Links: len(n.links), Peers: len(n.peers), Groups: len(n.groups), Contacts: len(n.contacts)}
	for _, p := range n.peers {
		if p.online {
			s.OnlinePeers++
		}
	}
	for _, ss := range n.sessions {
		if ss.sess != nil {
			s.Sessions++
		}
	}
	n.mu.Unlock()
	s.SyncItems, s.SyncBytes = n.syncs.size()
	if n.couriers != nil {
		s.CourierEnvelopes, s.CourierBytes = n.couriers.stats()
	}
	return s
}
