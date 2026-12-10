package mobile

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"ella.to/bitchat"
)

// ---------------------------------------------------------------- channels

// JoinChannel joins a channel ("general", "geo:dr5ru", or "*" for all).
func (m *Node) JoinChannel(name string) error { return m.n.JoinChannel(name) }

// LeaveChannel leaves a channel.
func (m *Node) LeaveChannel(name string) { m.n.LeaveChannel(name) }

// JoinNearby joins the location channel for a position plus its 8
// neighbouring cells. level: 2 region, 4 province, 5 city, 6 neighborhood,
// 7 block. It returns the centre channel name.
func (m *Node) JoinNearby(lat, lon float64, level int) (string, error) {
	chans := bitchat.NearbyChannels(lat, lon, level)
	return chans[0], m.n.JoinChannel(chans...)
}

// GeohashChannel returns the location channel name for a position.
func GeohashChannel(lat, lon float64, level int) string {
	return bitchat.GeohashChannel(lat, lon, level)
}

// SendChannel posts to a channel.
func (m *Node) SendChannel(channel, text string) error { return m.n.SendChannel(channel, text) }

// ------------------------------------------------------------------ groups

func parsePeers(csv string) ([]bitchat.PeerID, error) {
	var out []bitchat.PeerID
	for _, s := range strings.Split(csv, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		id, err := bitchat.ParsePeerID(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// CreateGroup creates a private group; members is a comma-separated list of
// peer IDs. Returns the group ID.
func (m *Node) CreateGroup(name, members string) (string, error) {
	ids, err := parsePeers(members)
	if err != nil {
		return "", err
	}
	gid, err := m.n.CreateGroup(name, ids...)
	return gid.String(), err
}

// AddGroupMembers adds comma-separated peer IDs (creator only).
func (m *Node) AddGroupMembers(groupID, members string) error {
	gid, err := bitchat.ParseGroupID(groupID)
	if err != nil {
		return err
	}
	ids, err := parsePeers(members)
	if err != nil {
		return err
	}
	return m.n.AddGroupMembers(gid, ids...)
}

// RemoveGroupMembers removes comma-separated peer IDs (creator only).
func (m *Node) RemoveGroupMembers(groupID, members string) error {
	gid, err := bitchat.ParseGroupID(groupID)
	if err != nil {
		return err
	}
	ids, err := parsePeers(members)
	if err != nil {
		return err
	}
	return m.n.RemoveGroupMembers(gid, ids...)
}

// SendGroup sends a message to a group and returns its ID.
func (m *Node) SendGroup(groupID, text string) (string, error) {
	gid, err := bitchat.ParseGroupID(groupID)
	if err != nil {
		return "", err
	}
	return m.n.SendGroup(gid, text)
}

// LeaveGroup forgets a group.
func (m *Node) LeaveGroup(groupID string) error {
	gid, err := bitchat.ParseGroupID(groupID)
	if err != nil {
		return err
	}
	m.n.LeaveGroup(gid)
	return nil
}

type groupJSON struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Creator   string   `json:"creator"`
	Members   []string `json:"members"`
	Epoch     uint32   `json:"epoch"`
	IsCreator bool     `json:"isCreator"`
}

// GroupsJSON lists groups as a JSON array.
func (m *Node) GroupsJSON() string {
	out := []groupJSON{}
	for _, g := range m.n.Groups() {
		j := groupJSON{ID: g.ID.String(), Name: g.Name, Creator: g.Creator.String(), Epoch: g.Epoch, IsCreator: g.IsCreator}
		for _, mb := range g.Members {
			j.Members = append(j.Members, mb.String())
		}
		out = append(out, j)
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// ExportGroups / ImportGroups persist groups (secret material: encrypt at rest).
func (m *Node) ExportGroups() ([]byte, error) { return m.n.ExportGroups() }
func (m *Node) ImportGroups(b []byte) error   { return m.n.ImportGroups(b) }

// CreateInvite returns a one-time invite (65 bytes, fits a QR code) that
// lets someone become a contact of this node; ttlSeconds 0 = 24 hours. It
// is how two privacy-mode nodes pair: neither answers strangers.
func (m *Node) CreateInvite(ttlSeconds int) ([]byte, error) {
	return m.n.CreateInvite(time.Duration(ttlSeconds) * time.Second)
}

// AcceptInvite registers an invite received out of band and returns the
// inviter's peer ID. The session opens by itself when the inviter is nearby.
func (m *Node) AcceptInvite(invite []byte) (string, error) {
	id, err := m.n.AcceptInvite(invite)
	return id.String(), err
}

// PinFingerprint records a contact's full fingerprint (64 hex characters)
// learned out of band and returns its peer ID. Keys later presented for
// that ID must match it. The 8-byte peer ID alone is an address, not proof
// of identity.
func (m *Node) PinFingerprint(fingerprint string) (string, error) {
	id, err := m.n.PinFingerprint(fingerprint)
	return id.String(), err
}

// ExportReplayState / ImportReplayState persist the memory of deliveries
// already made, so a recorded offline message cannot be replayed after a
// restart. Small, and contains no secrets.
func (m *Node) ExportReplayState() ([]byte, error) { return m.n.ExportReplayState() }
func (m *Node) ImportReplayState(b []byte) error   { return m.n.ImportReplayState(b) }

// ExportContacts / ImportContacts persist contacts with their secrets:
// privacy-mode recognition secrets and the keys for forward-secret offline
// messages. Save after sessions are established and when backgrounding.
func (m *Node) ExportContacts() ([]byte, error) { return m.n.ExportContacts() }
func (m *Node) ImportContacts(b []byte) error   { return m.n.ImportContacts(b) }

// ------------------------------------------------------------------- voice

// Voice is an outgoing push-to-talk burst.
type Voice struct{ v *bitchat.VoiceStream }

// StartVoice begins a burst; peerID "" = public (nearby, 3 hops).
// codec: 1 Opus, 2 Codec2, 3 PCM16 (informational).
func (m *Node) StartVoice(peerID string, codec int) (*Voice, error) {
	if codec < 0 || codec > 255 {
		return nil, errors.New("bitchat: invalid codec")
	}
	if peerID == "" {
		return &Voice{m.n.StartVoice(nil, uint8(codec))}, nil
	}
	id, err := bitchat.ParsePeerID(peerID)
	if err != nil {
		return nil, err
	}
	return &Voice{m.n.StartVoice(&id, uint8(codec))}, nil
}

// ID returns the burst ID.
func (v *Voice) ID() string { return v.v.ID() }

// Write sends one encoded audio frame (batched internally).
func (v *Voice) Write(frame []byte) error { return v.v.Write(frame) }

// Close ends the burst.
func (v *Voice) Close() error { return v.v.Close() }

// ------------------------------------------------------------------- stats

// StatsJSON returns node counters as JSON.
func (m *Node) StatsJSON() string {
	b, _ := json.Marshal(m.n.Stats())
	return string(b)
}
