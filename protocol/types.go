// Package protocol implements the bitchat-pq binary wire format.
//
// The framing is derived from the bitchat v2 packet format (fixed header,
// flag-gated optional sections, optional source route, raw-DEFLATE payload
// compression and block padding) but uses post-quantum cryptography:
// signatures are ML-DSA-65 (FIPS 204) and are therefore 3309 bytes instead of
// 64. Because of that the version byte is 3 and the format is intentionally
// not wire compatible with classic bitchat clients. See docs/PROTOCOL.md.
//
// All multi-byte integers are big-endian.
package protocol

import (
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// Version is the wire version emitted and accepted by this package.
	Version uint8 = 3

	// HeaderSize is the size of the fixed header:
	// version(1) type(1) ttl(1) timestamp(8) flags(1) payloadLength(4).
	HeaderSize = 16

	// PeerIDSize is the size of sender, recipient and route hop IDs.
	PeerIDSize = 8

	// SignatureSize is the size of an ML-DSA-65 signature.
	SignatureSize = 3309

	// MaxTTL is the default TTL originated packets start with (the hop
	// limit). Nodes may choose another (Config.TTL); announces carry the
	// originator's TTL so receivers can still tell direct neighbours apart.
	// Announces without that field are assumed to start at MaxTTL.
	MaxTTL uint8 = 7

	// MaxFrameSize caps the size of a single decoded frame (before
	// fragmentation reassembly this is what a link may carry).
	MaxFrameSize = 2 << 20

	// MaxPayloadSize caps any decoded (decompressed) payload.
	MaxPayloadSize = 2 << 20

	// maxDeflateRatio is the theoretical DEFLATE ceiling; anything claiming
	// a better ratio is a decompression bomb.
	maxDeflateRatio = 1032

	// compressionThreshold is the minimum payload size worth compressing.
	compressionThreshold = 256
)

// Flag bits in the header flags byte.
const (
	FlagHasRecipient uint8 = 0x01
	FlagHasSignature uint8 = 0x02
	FlagIsCompressed uint8 = 0x04
	FlagHasRoute     uint8 = 0x08
)

// offsets inside the fixed header.
const (
	offVersion   = 0
	offType      = 1
	offTTL       = 2
	offTimestamp = 3
	offFlags     = 11
	offLength    = 12
)

// MessageType identifies the payload carried by a packet.
type MessageType uint8

const (
	TypeAnnounce       MessageType = 0x01 // signed identity + nickname broadcast
	TypeMessage        MessageType = 0x02 // public chat message (UTF-8)
	TypeLeave          MessageType = 0x03 // signed "going away"
	TypeNoiseHandshake MessageType = 0x10 // pqXX handshake message (directed)
	TypeNoiseEncrypted MessageType = 0x11 // session-encrypted payload (directed)
	TypeFragment       MessageType = 0x20 // one piece of a larger packet
	TypeFileTransfer   MessageType = 0x22 // public file / binary blob

	TypeCourierEnvelope MessageType = 0x04 // store-and-forward sealed message
	TypeRequestSync     MessageType = 0x21 // gossip sync filter (one hop)
	TypeGroupMessage    MessageType = 0x25 // group-key encrypted broadcast
	TypeGroupFile       MessageType = 0x26 // group-key encrypted file
	TypeVoiceFrame      MessageType = 0x29 // push-to-talk burst packet
	TypeAnnounceV2      MessageType = 0x2C // identity-free presence (privacy mode)
	TypeChannelMessage  MessageType = 0x2D // public message in a named/geohash channel
	TypeSyncData        MessageType = 0x2E // gossip sync answer: one stored frame (one hop)
	TypeChannelFile     MessageType = 0x2F // public file in a named channel
)

func (t MessageType) String() string {
	switch t {
	case TypeAnnounce:
		return "announce"
	case TypeMessage:
		return "message"
	case TypeLeave:
		return "leave"
	case TypeNoiseHandshake:
		return "noiseHandshake"
	case TypeNoiseEncrypted:
		return "noiseEncrypted"
	case TypeFragment:
		return "fragment"
	case TypeFileTransfer:
		return "fileTransfer"
	case TypeCourierEnvelope:
		return "courierEnvelope"
	case TypeRequestSync:
		return "requestSync"
	case TypeGroupMessage:
		return "groupMessage"
	case TypeGroupFile:
		return "groupFile"
	case TypeVoiceFrame:
		return "voiceFrame"
	case TypeAnnounceV2:
		return "announceV2"
	case TypeChannelMessage:
		return "channelMessage"
	case TypeSyncData:
		return "syncData"
	case TypeChannelFile:
		return "channelFile"
	default:
		return fmt.Sprintf("type(0x%02x)", uint8(t))
	}
}

// compressible reports whether the packet type may carry a compressed
// payload. Encrypted and fragment payloads are incompressible or already
// contain compressed data.
func (t MessageType) compressible() bool {
	switch t {
	case TypeNoiseHandshake, TypeNoiseEncrypted, TypeFragment, TypeCourierEnvelope,
		TypeGroupMessage, TypeGroupFile, TypeVoiceFrame, TypeRequestSync, TypeSyncData:
		return false
	}
	return true
}

// PeerID is the 8-byte short identifier of a node on the mesh. It is the
// first 8 bytes of the node's identity fingerprint.
type PeerID [PeerIDSize]byte

// String returns the lowercase hex form of the ID.
func (p PeerID) String() string { return hex.EncodeToString(p[:]) }

// IsZero reports whether p is all zeros.
func (p PeerID) IsZero() bool { return p == PeerID{} }

// ParsePeerID parses a 16 character hex peer ID.
func ParsePeerID(s string) (PeerID, error) {
	var p PeerID
	b, err := hex.DecodeString(s)
	if err != nil {
		return p, fmt.Errorf("protocol: invalid peer id %q: %w", s, err)
	}
	if len(b) != PeerIDSize {
		return p, fmt.Errorf("protocol: invalid peer id %q: want %d bytes, got %d", s, PeerIDSize, len(b))
	}
	copy(p[:], b)
	return p, nil
}

// Errors returned by the decoder.
var (
	ErrShort       = errors.New("protocol: frame too short")
	ErrVersion     = errors.New("protocol: unsupported version")
	ErrMalformed   = errors.New("protocol: malformed frame")
	ErrTooLarge    = errors.New("protocol: frame or payload too large")
	ErrCompression = errors.New("protocol: invalid compressed payload")
)
