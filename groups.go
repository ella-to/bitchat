package bitchat

import (
	"crypto/rand"
	"encoding/binary"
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

// The key travels in a private session and the messages are broadcasts, so
// the two take different routes: a message often arrives before the key it
// needs (the first message after an invite, or after a rotation). Such
// messages are held (bounded) and opened when the key arrives.
const (
	maxEarlyGroupPerGroup = 32
	maxEarlyGroupTotal    = 256
	maxEarlyGroupBytes    = 2 << 20
	earlyGroupLifetime    = 10 * time.Minute
)

// earlyGroupPacket is a group broadcast waiting for its key.
type earlyGroupPacket struct {
	group GroupID
	epoch uint32
	pkt   *protocol.Packet
	frame []byte
	at    time.Time
}

// holdGroupLocked keeps a group broadcast whose key we do not hold yet.
// When the store is full the oldest entry goes, and entries of groups we
// are not in go first: every node sees the traffic of groups it merely
// relays, and that must not push out what its own groups are waiting for.
func (n *Node) holdGroupLocked(group GroupID, epoch uint32, pkt *protocol.Packet, frame []byte) {
	if len(frame) > maxEarlyGroupBytes {
		return
	}
	now := time.Now()
	n.earlyGroup = slices.DeleteFunc(n.earlyGroup, func(e earlyGroupPacket) bool {
		if now.Sub(e.at) < earlyGroupLifetime {
			return false
		}
		n.earlyGroupBytes -= len(e.frame)
		return true
	})
	evict := func(match func(earlyGroupPacket) bool) bool {
		i := slices.IndexFunc(n.earlyGroup, match) // the store is in arrival order
		if i < 0 {
			return false
		}
		n.earlyGroupBytes -= len(n.earlyGroup[i].frame)
		n.earlyGroup = slices.Delete(n.earlyGroup, i, i+1)
		return true
	}
	same := func(e earlyGroupPacket) bool { return e.group == group }
	foreign := func(e earlyGroupPacket) bool { return n.groups[e.group] == nil }
	any := func(earlyGroupPacket) bool { return true }

	held := 0
	for _, e := range n.earlyGroup {
		if e.group == group {
			held++
		}
	}
	if held >= maxEarlyGroupPerGroup {
		evict(same)
	}
	for len(n.earlyGroup) >= maxEarlyGroupTotal || n.earlyGroupBytes+len(frame) > maxEarlyGroupBytes {
		if !evict(foreign) && !evict(any) {
			break
		}
	}
	n.earlyGroup = append(n.earlyGroup, earlyGroupPacket{group: group, epoch: epoch, pkt: pkt, frame: frame, at: now})
	n.earlyGroupBytes += len(frame)
}

// takeEarlyGroupLocked removes and returns the held broadcasts of a group
// up to a key epoch.
func (n *Node) takeEarlyGroupLocked(group GroupID, epoch uint32) []earlyGroupPacket {
	var out []earlyGroupPacket
	n.earlyGroup = slices.DeleteFunc(n.earlyGroup, func(e earlyGroupPacket) bool {
		if e.group != group || e.epoch > epoch {
			return false
		}
		n.earlyGroupBytes -= len(e.frame)
		if time.Since(e.at) < earlyGroupLifetime {
			out = append(out, e)
		}
		return true
	})
	return out
}

// releaseEarlyGroup opens the broadcasts that waited for a key.
func (n *Node) releaseEarlyGroup(early []earlyGroupPacket) {
	for _, e := range early {
		switch e.pkt.Type {
		case protocol.TypeGroupMessage:
			n.groupMessage(e.pkt, e.frame, true)
		case protocol.TypeGroupFile:
			n.groupFile(e.pkt, e.frame, true)
		}
	}
}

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
	// prevUntil is when the previous epoch's key stops being accepted.
	// Removed members still hold that key, so it only stays valid long
	// enough for messages sent before the rotation to arrive.
	prevUntil time.Time
}

// retireKeyLocked makes the current key the previous one, valid for as
// long as a message sent under it can still be delivered.
func (n *Node) retireKeyLocked(g *group) {
	g.prevKey, g.prevEpoch = g.key, g.state.Epoch
	g.prevUntil = time.Now().Add(n.cfg.SyncWindow + n.cfg.MaxClockSkew)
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
	n.retireKeyLocked(g)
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
	n.takeEarlyGroupLocked(id, ^uint32(0))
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
	return n.SendGroupID(id, newMessageID(), text)
}

// SendGroupID is SendGroup with a caller-chosen message ID (e.g. to resend
// a message idempotently; receivers' applications deduplicate by ID).
func (n *Node) SendGroupID(id GroupID, msgID, text string) (string, error) {
	if len(text) == 0 || len(text) > MaxMessageLen || !utf8.ValidString(text) {
		return "", errors.New("bitchat: invalid message")
	}
	if err := validMessageID(msgID); err != nil {
		return "", err
	}
	m := protocol.PrivateMessage{ID: msgID, Content: text}
	pt, err := m.Encode()
	if err != nil {
		return "", err
	}
	return m.ID, n.sendGroupSealed(id, protocol.TypeGroupMessage, pt)
}

// SendGroupFile sends a file (max protocol.MaxFileSize) to a group and
// returns the file ID. Files travel and sync like group messages, so keep
// them small on Bluetooth meshes.
func (n *Node) SendGroupFile(id GroupID, name, mime string, data []byte) (string, error) {
	return n.SendGroupFileID(id, newMessageID(), name, mime, data)
}

// SendGroupFileID is SendGroupFile with a caller-chosen file ID.
func (n *Node) SendGroupFileID(id GroupID, fileID, name, mime string, data []byte) (string, error) {
	f := protocol.File{ID: fileID, Name: name, MIME: mime, Content: data}
	return fileID, n.SendGroupFileOf(id, f)
}

// SendGroupFileOf is SendPrivateFileOf for a group.
func (n *Node) SendGroupFileOf(id GroupID, f protocol.File) error {
	if err := validMessageID(f.ID); err != nil {
		return err
	}
	pt, err := f.Encode()
	if err != nil {
		return err
	}
	return n.sendGroupSealed(id, protocol.TypeGroupFile, pt)
}

// sendGroupSealed encrypts pt under the group's current key and floods it.
func (n *Node) sendGroupSealed(id GroupID, t protocol.MessageType, pt []byte) error {
	n.mu.Lock()
	g := n.groups[id]
	if g == nil {
		n.mu.Unlock()
		return errors.New("bitchat: unknown group")
	}
	key, epoch := g.key, g.state.Epoch
	n.mu.Unlock()
	gc := protocol.GroupCiphertext{Group: id, Epoch: epoch}
	rand.Read(gc.Nonce[:])
	ts := nowMillis()
	aead, _ := chacha20poly1305.NewX(key)
	gc.Ciphertext = aead.Seal(nil, gc.Nonce[:], pt, groupADFor(t, id, epoch, n.curAddr(), ts))
	pkt, err := n.newPacketAt(t, nil, gc.Encode(), !n.cfg.DisableMessageSigning, ts)
	if err != nil {
		return err
	}
	return n.sendOwn(pkt)
}

// groupADFor is the associated data of a group ciphertext. It
// domain-separates group messages from group files (one can never be
// replayed as the other) and binds the group, key epoch, sender address and
// packet timestamp, so nobody without the key can re-send an old message as
// a new one or under another sender's name.
func groupADFor(t protocol.MessageType, id GroupID, epoch uint32, sender PeerID, ts uint64) []byte {
	label := "bitchat-pq/v1/group"
	if t == protocol.TypeGroupFile {
		label = "bitchat-pq/v1/group-file"
	}
	ad := append([]byte(label), id[:]...)
	ad = binary.BigEndian.AppendUint32(ad, epoch)
	ad = append(ad, sender[:]...)
	return binary.BigEndian.AppendUint64(ad, ts)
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
	if g != nil && g.state.Creator != st.Creator {
		// Group IDs travel in the clear in every group message. Without
		// this check anyone could send a roster for an existing group ID
		// naming themselves creator, and replace its members and key.
		n.mu.Unlock()
		n.reject(protocol.TypeGroupMessage, from, "group change by someone who is not its creator")
		return
	}
	if g != nil && st.Epoch <= g.state.Epoch {
		n.mu.Unlock()
		return // stale or replayed
	}
	if !st.Has(n.me) || len(m.Key) == 0 {
		if g != nil {
			delete(n.groups, st.ID)
			n.takeEarlyGroupLocked(st.ID, ^uint32(0))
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
		n.retireKeyLocked(g)
	}
	g.state, g.key = *st, m.Key
	info := n.groupInfoLocked(g)
	early := n.takeEarlyGroupLocked(st.ID, st.Epoch)
	n.mu.Unlock()
	if isNew {
		n.events.push(GroupJoined{Group: info})
	} else {
		n.events.push(GroupUpdated{Group: info})
	}
	n.releaseEarlyGroup(early) // messages that got here before this key
}

// handleGroupMessage decrypts a group broadcast if we are a member.
func (n *Node) handleGroupMessage(pkt *protocol.Packet, frame []byte) {
	n.groupMessage(pkt, frame, false)
}

func (n *Node) groupMessage(pkt *protocol.Packet, frame []byte, held bool) {
	gid, from, nick, verified, pt := n.openGroup(pkt, frame, held)
	if pt == nil {
		return
	}
	m, err := protocol.DecodePrivateMessage(pt)
	if err != nil {
		return
	}
	n.events.push(GroupMessage{
		GroupID: gid, ID: m.ID, From: from, Nickname: nick, Text: m.Content,
		Timestamp: time.UnixMilli(int64(pkt.Timestamp)), Verified: verified,
	})
}

// handleGroupFile decrypts a group file if we are a member.
func (n *Node) handleGroupFile(pkt *protocol.Packet, frame []byte) {
	n.groupFile(pkt, frame, false)
}

func (n *Node) groupFile(pkt *protocol.Packet, frame []byte, held bool) {
	gid, from, nick, verified, pt := n.openGroup(pkt, frame, held)
	if pt == nil {
		return
	}
	f, err := protocol.DecodeFile(pt)
	if err != nil {
		return
	}
	n.events.push(GroupFileReceived{
		GroupID: gid, From: from, Nickname: nick, File: *f,
		Timestamp: time.UnixMilli(int64(pkt.Timestamp)), Verified: verified,
	})
}

// openGroup checks a group packet's signature, keeps it for gossip sync and
// decrypts it if we are a member and the sender is on the roster. pt is nil
// if the packet is not for us.
//
// held marks a broadcast that waited for its key: it was counted as seen
// when it arrived, and is not held a second time.
func (n *Node) openGroup(pkt *protocol.Packet, frame []byte, held bool) (gid GroupID, from PeerID, nick string, verified bool, pt []byte) {
	gc, err := protocol.DecodeGroupCiphertext(pkt.Payload)
	if err != nil {
		return
	}
	nick, verified, ok := n.verifiedSender(pkt)
	if !ok || !n.acceptUnsigned(pkt, verified) {
		return // forged signature
	}
	if !held {
		if _, first := n.firstContent(pkt); !first {
			return // the same message in another encoding
		}
		n.syncs.add(pkt, frame) // members that are away can catch up via any node
	}

	n.mu.Lock()
	g := n.groups[gc.Group]
	var key []byte
	var members []PeerID
	if g != nil {
		if g.prevKey != nil && time.Now().After(g.prevUntil) {
			clear(g.prevKey)
			g.prevKey = nil
		}
		switch {
		case gc.Epoch == g.state.Epoch:
			key = g.key
		case gc.Epoch == g.prevEpoch && g.prevKey != nil:
			key = g.prevKey
		}
		members = g.state.Members
	}
	if !held && (g == nil || gc.Epoch > g.state.Epoch) {
		n.holdGroupLocked(gc.Group, gc.Epoch, pkt, frame) // its key may be on the way
	}
	from = n.resolveLocked(pkt.Sender)
	n.mu.Unlock()
	if key == nil || !slices.Contains(members, from) {
		return
	}
	aead, _ := chacha20poly1305.NewX(key)
	out, err := aead.Open(nil, gc.Nonce[:], gc.Ciphertext, groupADFor(pkt.Type, gc.Group, gc.Epoch, pkt.Sender, pkt.Timestamp))
	if err != nil {
		return
	}
	return gc.Group, from, nick, verified, out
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
	PrevUntil time.Time           `json:"prevUntil,omitempty"`
}

// ExportGroups serialises group rosters and keys (secret: store it
// encrypted) so they survive restarts.
func (n *Node) ExportGroups() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []groupExport
	for _, g := range n.groups {
		out = append(out, groupExport{State: g.state, Key: g.key, PrevKey: g.prevKey, PrevEpoch: g.prevEpoch, PrevUntil: g.prevUntil})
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
		n.groups[e.State.ID] = &group{state: e.State, key: e.Key, prevKey: e.PrevKey, prevEpoch: e.PrevEpoch, prevUntil: e.PrevUntil}
	}
	return nil
}
