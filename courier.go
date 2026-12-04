package bitchat

import "ella.to/bitchat/protocol"

func (n *Node) shouldUseCourierLocked(to PeerID, t protocol.NoisePayloadType) bool { return false }

func (n *Node) courierDepositLocked(to PeerID, t protocol.NoisePayloadType, data []byte) ([]outFrame, error) {
	return nil, nil
}
