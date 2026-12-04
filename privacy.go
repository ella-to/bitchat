package bitchat

import "ella.to/bitchat/noise"

// onSessionLocked is called when a session with identity id is established.
func (n *Node) onSessionLocked(id PeerID, sess *noise.Session) {}
