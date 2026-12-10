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
	case protocol.NoiseRecognition:
		n.handleRecognition(from, data)
	case protocol.NoiseOfflineKey:
		n.handleOfflineKey(from, data)
	case protocol.NoiseOfflineKeyAck:
		n.handleOfflineKeyAck(from, data)
	case protocol.NoiseVoiceFrame:
		n.mu.Lock()
		nick := ""
		if p := n.peers[from]; p != nil {
			nick = p.nickname
		}
		n.mu.Unlock()
		n.handleVoice(from, nick, data, nil, true)
	}
}
