package bitchat

import "ella.to/bitchat/protocol"

// directedFramesLocked encodes and routes a packet addressed to identity to.
func (n *Node) directedFramesLocked(pkt *protocol.Packet, to PeerID, wantAck bool) ([]outFrame, error) {
	return n.framesLocked(pkt)
}

// confirmDelivery is called when a delivery receipt arrives.
func (n *Node) confirmDelivery(msgID string) {}
