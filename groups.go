package bitchat

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"

	"ella.to/bitchat/protocol"
)

// Private groups.
//
// A group is a roster managed by its creator plus a 32-byte symmetric key.
// The creator hands the roster and key to each member over the pairwise
// post-quantum session (NoiseGroupInvite / NoiseGroupUpdate), or in a
// courier envelope if the member is offline; members only accept roster
// changes from the creator. Group messages are flooded as TypeGroupMessage,
// encrypted with XChaCha20-Poly1305 under the current key and (by default)
// signed by the sender with ML-DSA. Removing a member rotates the key.

// GroupID identifies a group.
type GroupID = protocol.GroupID

// ParseGroupID parses a hex group ID.
func ParseGroupID(s string) (GroupID, error) { return protocol.ParseGroupID(s) }

// GroupInfo describes a group this node belongs to.
type GroupInfo struct {
	ID        GroupID
	Name      string
	Creator   PeerID
	Members   []PeerID
	Epoch     uint32
	IsCreator bool
}

type group struct {
	state     protocol.GroupState
	key       []byte
	prevKey   []byte
	prevEpoch uint32
}

func (n *Node) groupInfoLocked(g *group) GroupInfo {
	return GroupInfo{
		ID: g.state.ID, Name: g.state.Name, Creator: g.state.Creator,
		Members: slices.Clone(g.state.Members), Epoch: g.state.Epoch,
		IsCreator: g.state.Creator == n.me,
	}
}

// CreateGroup creates a group with the given members (this node is added
// automatically) and invites them.
func (n *Node) CreateGroup(name string, members ...PeerID) (GroupID, error) {
	var id GroupID
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return id, errors.New("bitchat: invalid group name")
	}
	rand.Read(id[:])
	st := protocol.GroupState{ID: id, Name: name, Creator: n.me, Epoch: 1, Members: uniqueMembers(n.me, members)}
	if len(st.Members) > protocol.MaxGroupMembers {
		return id, errors.New("bitchat: too many group members")
	}
	key := make([]byte, chacha20poly1305.KeySize)
	rand.Read(key)
	n.mu.Lock()
	g := &group{state: st, key: key}
	n.groups[id] = g
	info := n.groupInfoLocked(g)
	n.mu.Unlock()
	n.events.push(GroupJoined{Group: info})
	return id, n.distributeGroup(g, st.Members, nil)
}

// AddGroupMembers adds members (creator only) and rotates the key.
func (n *Node) AddGroupMembers(id GroupID, members ...PeerID) error {
	return n.changeGroup(id, func(st *protocol.GroupState) []PeerID {
		st.Members = uniqueMembers(st.Members[0], append(st.Members, members...))
		return nil
	})
}

// RemoveGroupMembers removes members (creator only) and rotates the key so
// removed members cannot read new messages.
func (n *Node) RemoveGroupMembers(id GroupID, members ...PeerID) error {
	return n.changeGroup(id, func(st *protocol.GroupState) []PeerID {
		var removed []PeerID
		st.Members = slices.DeleteFunc(st.Members, func(m PeerID) bool {
			if m != st.Creator && slices.Contains(members, m) {
				removed = append(removed, m)
				return true
			}
			return false
		})
		return removed
	})
}

// RotateGroupKey issues a fresh key to the current members (creator only).
func (n *Node) RotateGroupKey(id GroupID) error {
	return n.changeGroup(id, func(*protocol.GroupState) []PeerID { return nil })
}

func (n *Node) changeGroup(id GroupID, change func(*protocol.GroupState) (removed []PeerID)) error {
	n.mu.Lock()
	g := n.groups[id]
	if g == nil {
		n.mu.Unlock()
		return errors.New("bitchat: unknown group")
	}
	if g.state.Creator != n.me {
		n.mu.Unlock()
		return errors.New("bitchat: only the group creator can change it")
	}
	st := g.state
	st.Members = slices.Clone(st.Members)
	removed := change(&st)
	if len(st.Members) > protocol.MaxGroupMembers {
		n.mu.Unlock()
		return errors.New("bitchat: too many group members")
	}
	st.Epoch++
	key := make([]byte, chacha20poly1305.KeySize)
	rand.Read(key)
	g.prevKey, g.prevEpoch = g.key, g.state.Epoch
	g.state, g.key = st, key
	info := n.groupInfoLocked(g)
	n.mu.Unlock()
	n.events.push(GroupUpdated{Group: info})
	return n.distributeGroup(g, st.Members, removed)
}

// distributeGroup sends the roster and key to members, and the roster
// without a key to removed members.
func (n *Node) distributeGroup(g *group, members, removed []PeerID) error {
	n.mu.Lock()
	withKey, err := (&protocol.GroupKeyMessage{State: &g.state, Key: g.key}).Encode()
	if err != nil {
		n.mu.Unlock()
		return err
	}
	noKey, _ := (&protocol.GroupKeyMessage{State: &g.state}).Encode()
	t := protocol.NoiseGroupUpdate
	if g.state.Epoch == 1 {
		t = protocol.NoiseGroupInvite
	}
	n.mu.Unlock()
	var errs []error
	for _, m := range members {
		if m != n.me {
			errs = append(errs, n.sendEncrypted(m, t, withKey, ""))
		}
	}
	for _, m := range removed {
		errs = append(errs, n.sendEncrypted(m, protocol.NoiseGroupUpdate, noKey, ""))
	}
	return errors.Join(errs...)
}

// LeaveGroup forgets a group locally.
func (n *Node) LeaveGroup(id GroupID) {
	n.mu.Lock()
	delete(n.groups, id)
	n.mu.Unlock()
}

// Groups lists the groups this node belongs to.
func (n *Node) Groups() []GroupInfo {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]GroupInfo, 0, len(n.groups))
	for _, g := range n.groups {
		out = append(out, n.groupInfoLocked(g))
	}
	return out
}

// SendGroup sends a message to a group and returns its ID.
func (n *Node) SendGroup(id GroupID, text string) (string, error) {
	if len(text) == 0 || len(text) > MaxMessageLen || !utf8.ValidString(text) {
		return "", errors.New("bitchat: invalid message")
	}
	n.mu.Lock()
	g := n.groups[id]
	if g == nil {
		n.mu.Unlock()
		return "", errors.New("bitchat: unknown group")
	}
	key, epoch := g.key, g.state.Epoch
	n.mu.Unlock()

	m := protocol.PrivateMessage{ID: newMessageID(), Content: text}
	pt, err := m.Encode()
	if err != nil {
		return "", err
	}
	gc := protocol.GroupCiphertext{Group: id, Epoch: epoch}
	rand.Read(gc.Nonce[:])
	aead, _ := chacha20poly1305.NewX(key)
	gc.Ciphertext = aead.Seal(nil, gc.Nonce[:], pt, groupAD(id, epoch, n.curAddr()))
	pkt, err := n.newPacket(protocol.TypeGroupMessage, nil, gc.Encode(), !n.cfg.DisableMessageSigning)
	if err != nil {
		return "", err
	}
	return m.ID, n.sendOwn(pkt)
}

func groupAD(id GroupID, epoch uint32, sender PeerID) []byte {
	ad := append([]byte("bitchat-pq/v1/group"), id[:]...)
	ad = append(ad, byte(epoch>>24), byte(epoch>>16), byte(epoch>>8), byte(epoch))
	return append(ad, sender[:]...)
}

// handleGroupKey processes an invite or update from a group creator.
func (n *Node) handleGroupKey(from PeerID, t protocol.NoisePayloadType, data []byte) {
	m, err := protocol.DecodeGroupKeyMessage(data)
	if err != nil || m.State.Creator != from {
		return // only the creator may change a group
	}
	st := m.State
	n.mu.Lock()
	g := n.groups[st.ID]
	if g != nil && st.Epoch <= g.state.Epoch {
		n.mu.Unlock()
		return // stale or replayed
	}
	if !st.Has(n.me) || len(m.Key) == 0 {
		if g != nil {
			delete(n.groups, st.ID)
			n.mu.Unlock()
			n.events.push(GroupRemoved{GroupID: st.ID})
			return
		}
		n.mu.Unlock()
		return
	}
	isNew := g == nil
	if isNew {
		g = &group{}
		n.groups[st.ID] = g
	} else {
		g.prevKey, g.prevEpoch = g.key, g.state.Epoch
	}
	g.state, g.key = *st, m.Key
	info := n.groupInfoLocked(g)
	n.mu.Unlock()
	if isNew {
		n.events.push(GroupJoined{Group: info})
	} else {
		n.events.push(GroupUpdated{Group: info})
	}
}

// handleGroupMessage decrypts a group broadcast if we are a member.
func (n *Node) handleGroupMessage(pkt *protocol.Packet, frame []byte) {
	gc, err := protocol.DecodeGroupCiphertext(pkt.Payload)
	if err != nil {
		return
	}
	nick, verified, ok := n.verifiedSender(pkt)
	if !ok {
		return // forged signature
	}
	n.syncs.add(pkt, frame) // members that are away can catch up via any node

	n.mu.Lock()
	g := n.groups[gc.Group]
	var key []byte
	var members []PeerID
	if g != nil {
		switch gc.Epoch {
		case g.state.Epoch:
			key = g.key
		case g.prevEpoch:
			key = g.prevKey
		}
		members = g.state.Members
	}
	from := n.resolveLocked(pkt.Sender)
	n.mu.Unlock()
	if key == nil {
		return
	}
	aead, _ := chacha20poly1305.NewX(key)
	pt, err := aead.Open(nil, gc.Nonce[:], gc.Ciphertext, groupAD(gc.Group, gc.Epoch, pkt.Sender))
	if err != nil {
		return
	}
	m, err := protocol.DecodePrivateMessage(pt)
	if err != nil || !slices.Contains(members, from) {
		return
	}
	n.events.push(GroupMessage{
		GroupID: gc.Group, ID: m.ID, From: from, Nickname: nick, Text: m.Content,
		Timestamp: time.UnixMilli(int64(pkt.Timestamp)), Verified: verified,
	})
}

func uniqueMembers(first PeerID, ms []PeerID) []PeerID {
	out := []PeerID{first}
	for _, m := range ms {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

type groupExport struct {
	State     protocol.GroupState `json:"state"`
	Key       []byte              `json:"key"`
	PrevKey   []byte              `json:"prevKey,omitempty"`
	PrevEpoch uint32              `json:"prevEpoch,omitempty"`
}

// ExportGroups serialises group rosters and keys (secret: store it
// encrypted) so they survive restarts.
func (n *Node) ExportGroups() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []groupExport
	for _, g := range n.groups {
		out = append(out, groupExport{State: g.state, Key: g.key, PrevKey: g.prevKey, PrevEpoch: g.prevEpoch})
	}
	return json.Marshal(out)
}

// ImportGroups restores groups saved with ExportGroups.
func (n *Node) ImportGroups(b []byte) error {
	var in []groupExport
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, e := range in {
		if len(e.Key) != chacha20poly1305.KeySize {
			return errors.New("bitchat: invalid group key")
		}
		n.groups[e.State.ID] = &group{state: e.State, key: e.Key, prevKey: e.PrevKey, prevEpoch: e.PrevEpoch}
	}
	return nil
}
