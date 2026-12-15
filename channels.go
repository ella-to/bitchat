package bitchat

import (
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"ella.to/bitchat/geohash"
	"ella.to/bitchat/protocol"
)

// Channels.
//
// Channel messages are signed public broadcasts tagged with a channel name.
// Every node relays and syncs all channels, but only emits ChannelMessage
// events for channels it joined ("*" joins all). Location channels are
// named "geo:<geohash>"; see GeohashChannel and NearbyChannels.

// GeohashChannel returns the location channel for a position at a
// geohash precision level (geohash.Block ... geohash.Region).
func GeohashChannel(lat, lon float64, level int) string {
	return "geo:" + geohash.Encode(lat, lon, level)
}

// NearbyChannels returns the location channel for a position plus the 8
// surrounding cells, so people just across a cell border are included.
func NearbyChannels(lat, lon float64, level int) []string {
	h := geohash.Encode(lat, lon, level)
	out := []string{"geo:" + h}
	ns, _ := geohash.Neighbors(h)
	for _, n := range ns {
		out = append(out, "geo:"+n)
	}
	return out
}

// normalizeChannel lowercases and trims a channel name.
func normalizeChannel(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "#")))
	if name == "" || len(name) > protocol.MaxChannelNameLen || !utf8.ValidString(name) {
		return "", errors.New("bitchat: invalid channel name")
	}
	if g, ok := strings.CutPrefix(name, "geo:"); ok && !geohash.Valid(g) {
		return "", errors.New("bitchat: invalid geohash channel")
	}
	return name, nil
}

// JoinChannel subscribes to channel events ("*" = every channel).
func (n *Node) JoinChannel(names ...string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, name := range names {
		if name == "*" {
			n.channels["*"] = true
			continue
		}
		c, err := normalizeChannel(name)
		if err != nil {
			return err
		}
		n.channels[c] = true
	}
	return nil
}

// LeaveChannel unsubscribes from channels.
func (n *Node) LeaveChannel(names ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, name := range names {
		if c, err := normalizeChannel(name); err == nil {
			delete(n.channels, c)
		}
		if name == "*" {
			delete(n.channels, "*")
		}
	}
}

// Channels lists joined channels.
func (n *Node) Channels() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, 0, len(n.channels))
	for c := range n.channels {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// SendChannel posts a message to a channel (joining is not required).
func (n *Node) SendChannel(channel, text string) error {
	c, err := normalizeChannel(channel)
	if err != nil {
		return err
	}
	if len(text) == 0 || len(text) > MaxMessageLen || !utf8.ValidString(text) {
		return errors.New("bitchat: invalid message")
	}
	payload, err := (&protocol.ChannelMessage{Channel: c, Text: text}).Encode()
	if err != nil {
		return err
	}
	pkt, err := n.newPacket(protocol.TypeChannelMessage, nil, payload, !n.cfg.DisableMessageSigning)
	if err != nil {
		return err
	}
	return n.sendOwn(pkt)
}

// SendChannelFile posts a file (max protocol.MaxFileSize) to a channel and
// returns its ID. It is public and signed, like a channel message, and
// travels and syncs like one, so keep files small on Bluetooth meshes.
func (n *Node) SendChannelFile(channel, name, mime string, data []byte) (string, error) {
	f := protocol.File{ID: newMessageID(), Name: name, MIME: mime, Content: data}
	return f.ID, n.SendChannelFileOf(channel, f)
}

// SendChannelFileOf posts a file with all that can be said about it
// (File.Meta); its ID must be set. Receivers' applications deduplicate by
// ID, so a file can be posted again.
func (n *Node) SendChannelFileOf(channel string, f protocol.File) error {
	c, err := normalizeChannel(channel)
	if err != nil {
		return err
	}
	if err := validMessageID(f.ID); err != nil {
		return err
	}
	payload, err := (&protocol.ChannelFile{Channel: c, File: f}).Encode()
	if err != nil {
		return err
	}
	pkt, err := n.newPacket(protocol.TypeChannelFile, nil, payload, !n.cfg.DisableMessageSigning)
	if err != nil {
		return err
	}
	return n.sendOwn(pkt)
}

func (n *Node) handleChannelFile(pkt *protocol.Packet, frame []byte) {
	m, err := protocol.DecodeChannelFile(pkt.Payload)
	if err != nil || validMessageID(m.File.ID) != nil {
		return
	}
	nick, verified, ok := n.verifiedSender(pkt)
	if !ok || !n.acceptUnsigned(pkt, verified) {
		return
	}
	if _, first := n.firstContent(pkt); !first {
		return // the same file in another encoding
	}
	n.syncs.add(pkt, frame)
	n.mu.Lock()
	joined := n.channels[m.Channel] || n.channels["*"]
	n.mu.Unlock()
	if !joined {
		return
	}
	n.events.push(ChannelFileReceived{
		Channel: m.Channel, From: n.senderID(pkt), Nickname: nick, File: m.File,
		Timestamp: time.UnixMilli(int64(pkt.Timestamp)), Verified: verified,
	})
}

func (n *Node) handleChannelMessage(pkt *protocol.Packet, frame []byte) {
	m, err := protocol.DecodeChannelMessage(pkt.Payload)
	if err != nil || len(m.Text) > MaxMessageLen {
		return
	}
	nick, verified, ok := n.verifiedSender(pkt)
	if !ok || !n.acceptUnsigned(pkt, verified) {
		return
	}
	id, first := n.firstContent(pkt)
	if !first {
		return // the same message in another encoding
	}
	n.syncs.add(pkt, frame)
	n.mu.Lock()
	joined := n.channels[m.Channel] || n.channels["*"]
	n.mu.Unlock()
	if !joined {
		return
	}
	n.events.push(ChannelMessage{
		Channel: m.Channel, ID: hex.EncodeToString(id[:]), From: n.senderID(pkt), Nickname: nick,
		Text: m.Text, Timestamp: time.UnixMilli(int64(pkt.Timestamp)), Verified: verified,
	})
}
