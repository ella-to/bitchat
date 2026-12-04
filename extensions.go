package bitchat

import (
	"time"

	"ella.to/bitchat/protocol"
)

// handleExtendedPayload dispatches session payload types added by optional
// features (groups, voice).
func (n *Node) handleExtendedPayload(from PeerID, t protocol.NoisePayloadType, data []byte, ts time.Time) {
	switch t {
	case protocol.NoiseGroupInvite, protocol.NoiseGroupUpdate:
		n.handleGroupKey(from, t, data)
	}
}
