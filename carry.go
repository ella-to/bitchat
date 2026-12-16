package bitchat

import (
	"encoding/json"
	"errors"
	"time"

	"ella.to/bitchat/protocol"
)

// Carried data: what this node holds on behalf of others.
//
// A phone that walks between meshes carries two things for other people:
// courier envelopes for offline recipients and gossip sync items (recent
// public, channel and group traffic). Both live in memory. Mobile
// operating systems kill background apps freely, so applications save them
// with ExportCarried (e.g. when going to the background) and restore them
// with ImportCarried before Start. Everything inside is already signed or
// end-to-end encrypted, but the export reveals who talks to whom: store it
// encrypted.

const carryFormat = 1

type carryExport struct {
	Format  int             `json:"format"`
	Courier []carryEnvelope `json:"courier,omitempty"`
	Sync    [][]byte        `json:"sync,omitempty"`
}

type carryEnvelope struct {
	Recipient  PeerID    `json:"recipient"`
	Sender     PeerID    `json:"sender"`
	ID         [16]byte  `json:"id"`
	Frame      []byte    `json:"frame"`
	Expiry     time.Time `json:"expiry"`
	Deliveries int       `json:"deliveries"`
}

// ExportCarried serialises the courier envelopes and gossip sync items this
// node holds.
func (n *Node) ExportCarried() ([]byte, error) {
	out := carryExport{Format: carryFormat}
	if n.couriers != nil {
		n.couriers.mu.Lock()
		n.couriers.expireLocked(time.Now())
		for rcpt, items := range n.couriers.byRcpt {
			for _, it := range items {
				out.Courier = append(out.Courier, carryEnvelope{
					Recipient: rcpt, Sender: it.sender, ID: it.id, Frame: it.frame,
					Expiry: it.expiry, Deliveries: it.deliveries,
				})
			}
		}
		n.couriers.mu.Unlock()
	}
	n.syncs.mu.Lock()
	n.syncs.trimLocked()
	for _, it := range n.syncs.items {
		out.Sync = append(out.Sync, it.frame)
	}
	n.syncs.mu.Unlock()
	return json.Marshal(out)
}

// ImportCarried restores data saved with ExportCarried. Expired envelopes
// and sync items older than the sync window are skipped; envelopes are
// only restored on courier nodes.
func (n *Node) ImportCarried(b []byte) error {
	var in carryExport
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	if in.Format != carryFormat {
		return errors.New("bitchat: unknown carried data format")
	}
	now := time.Now()
	if n.couriers != nil {
		for _, e := range in.Courier {
			if !e.Expiry.After(now) || e.Deliveries >= courierMaxDeliveries {
				continue
			}
			if pkt, err := protocol.Decode(e.Frame); err != nil || pkt.Type != protocol.TypeCourierEnvelope {
				continue
			}
			n.couriers.add(e.Recipient, e.Sender, e.ID, e.Frame, e.Expiry, false)
			n.couriers.setDeliveries(e.ID, e.Recipient, e.Deliveries)
		}
	}
	for _, frame := range in.Sync {
		pkt, err := protocol.Decode(frame)
		if err != nil || !syncable(pkt.Type) || pkt.Recipient != nil || n.refused(pkt) || !n.timestampOK(pkt.Timestamp, now) {
			continue
		}
		n.seen.add(protocol.FrameID(frame), now)
		n.syncs.add(pkt, frame)
	}
	return nil
}

// setDeliveries restores an envelope's delivery count.
func (s *courierStore) setDeliveries(id [16]byte, rcpt PeerID, d int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range s.byRcpt[rcpt] {
		if it.id == id {
			it.deliveries = d
		}
	}
}

// ClearCarried drops everything this node holds for others: courier
// envelopes and gossip sync items (for example, to free a phone's
// storage). Packets seen before are still recognised as duplicates.
func (n *Node) ClearCarried() {
	if c := n.couriers; c != nil {
		c.mu.Lock()
		c.byRcpt = map[PeerID][]*courierItem{}
		c.bySender = map[PeerID]int{}
		c.ids = map[[16]byte]bool{}
		c.total, c.bytes = 0, 0
		c.mu.Unlock()
	}
	s := n.syncs
	s.mu.Lock()
	s.items = map[[16]byte]*syncItem{}
	s.announce = map[PeerID][16]byte{}
	s.bytes = 0
	s.mu.Unlock()
}
