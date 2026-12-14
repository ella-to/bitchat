package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// MaxNicknameLen bounds the nickname in announces (bytes of UTF-8).
const MaxNicknameLen = 64

// ---------------------------------------------------------------------------
// Announce (TypeAnnounce)

// Announcement TLV types (2-byte lengths, because PQ keys exceed 255 bytes).
const (
	tlvAnnNickname   = 0x01
	tlvAnnKEMKey     = 0x02 // ML-KEM-768 encapsulation key (1184 bytes)
	tlvAnnSigningKey = 0x03 // ML-DSA-65 public key (1952 bytes)
	tlvAnnNeighbors  = 0x04 // N * 8-byte peer IDs
	tlvAnnCaps       = 0x05 // big-endian capability bitfield
	tlvAnnTTL        = 0x06 // u8: the TTL the originator sends with
)

// Announcement is the payload of TypeAnnounce. Announces are always signed
// with the ML-DSA key they carry.
type Announcement struct {
	Nickname     string
	KEMKey       []byte
	SigningKey   []byte
	Neighbors    []PeerID
	Capabilities uint64
	// TTL is the TTL the sender originates packets with (0 = not sent,
	// meaning MaxTTL). An announce that arrives with this TTL came from a
	// direct neighbour.
	TTL uint8
}

// OriginTTL returns the TTL the announcing node originates packets with.
func (a *Announcement) OriginTTL() uint8 {
	if a.TTL == 0 {
		return MaxTTL
	}
	return a.TTL
}

// Encode encodes the announcement.
func (a *Announcement) Encode() ([]byte, error) {
	if len(a.Nickname) > MaxNicknameLen || !utf8.ValidString(a.Nickname) {
		return nil, fmt.Errorf("protocol: invalid nickname")
	}
	w := newTLV(2)
	if err := w.add(tlvAnnNickname, []byte(a.Nickname)); err != nil {
		return nil, err
	}
	if err := w.add(tlvAnnKEMKey, a.KEMKey); err != nil {
		return nil, err
	}
	if err := w.add(tlvAnnSigningKey, a.SigningKey); err != nil {
		return nil, err
	}
	if n := len(a.Neighbors); n > 0 {
		if n > 16 {
			n = 16
		}
		nb := make([]byte, 0, n*PeerIDSize)
		for _, id := range a.Neighbors[:n] {
			nb = append(nb, id[:]...)
		}
		if err := w.add(tlvAnnNeighbors, nb); err != nil {
			return nil, err
		}
	}
	if a.Capabilities != 0 {
		if err := w.add(tlvAnnCaps, binary.BigEndian.AppendUint64(nil, a.Capabilities)); err != nil {
			return nil, err
		}
	}
	if a.TTL != 0 && a.TTL != MaxTTL {
		if err := w.add(tlvAnnTTL, []byte{a.TTL}); err != nil {
			return nil, err
		}
	}
	return w.bytes(), nil
}

// DecodeAnnouncement parses an announcement payload.
func DecodeAnnouncement(b []byte) (*Announcement, error) {
	a := &Announcement{}
	var haveNick bool
	err := readTLV(b, 2, func(t uint8, v []byte) error {
		switch t {
		case tlvAnnNickname:
			if len(v) > MaxNicknameLen || !utf8.Valid(v) {
				return ErrMalformed
			}
			a.Nickname, haveNick = string(v), true
		case tlvAnnKEMKey:
			a.KEMKey = append([]byte(nil), v...)
		case tlvAnnSigningKey:
			a.SigningKey = append([]byte(nil), v...)
		case tlvAnnNeighbors:
			if len(v)%PeerIDSize != 0 {
				return ErrMalformed
			}
			for i := 0; i < len(v); i += PeerIDSize {
				var id PeerID
				copy(id[:], v[i:])
				a.Neighbors = append(a.Neighbors, id)
			}
		case tlvAnnCaps:
			if len(v) > 8 {
				return ErrMalformed
			}
			var c uint64
			for _, x := range v {
				c = c<<8 | uint64(x)
			}
			a.Capabilities = c
		case tlvAnnTTL:
			if len(v) != 1 {
				return ErrMalformed
			}
			a.TTL = v[0]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !haveNick || len(a.KEMKey) == 0 || len(a.SigningKey) == 0 {
		return nil, errors.New("protocol: announcement missing required fields")
	}
	return a, nil
}

// ---------------------------------------------------------------------------
// Fragments (TypeFragment)

// FragmentHeaderSize is the size of the fragment payload header:
// id(8) index(2) total(2) originalType(1).
const FragmentHeaderSize = 13

// MaxFragments bounds the number of fragments of one packet.
const MaxFragments = 4096

// Fragment is the payload of a TypeFragment packet. Concatenating the Data
// of all fragments (in index order) yields the complete encoded original
// frame.
type Fragment struct {
	ID           [8]byte
	Index        uint16
	Total        uint16
	OriginalType MessageType
	Data         []byte
}

// Encode encodes the fragment payload.
func (f *Fragment) Encode() []byte {
	b := make([]byte, 0, FragmentHeaderSize+len(f.Data))
	b = append(b, f.ID[:]...)
	b = binary.BigEndian.AppendUint16(b, f.Index)
	b = binary.BigEndian.AppendUint16(b, f.Total)
	b = append(b, uint8(f.OriginalType))
	return append(b, f.Data...)
}

// DecodeFragment parses a fragment payload.
func DecodeFragment(b []byte) (*Fragment, error) {
	if len(b) < FragmentHeaderSize {
		return nil, ErrShort
	}
	f := &Fragment{
		Index:        binary.BigEndian.Uint16(b[8:]),
		Total:        binary.BigEndian.Uint16(b[10:]),
		OriginalType: MessageType(b[12]),
		Data:         append([]byte(nil), b[FragmentHeaderSize:]...),
	}
	copy(f.ID[:], b[:8])
	if f.Total == 0 || f.Total > MaxFragments || f.Index >= f.Total {
		return nil, ErrMalformed
	}
	return f, nil
}

// ---------------------------------------------------------------------------
// Encrypted payloads (inside TypeNoiseEncrypted, after decryption)

// NoisePayloadType is the first byte of a decrypted session payload.
type NoisePayloadType uint8

const (
	NoisePrivateMessage NoisePayloadType = 0x01 // PrivateMessage TLV
	NoiseReadReceipt    NoisePayloadType = 0x02 // message ID (UTF-8)
	NoiseDelivered      NoisePayloadType = 0x03 // message ID (UTF-8)
	NoiseGroupInvite    NoisePayloadType = 0x06 // group state + key (creator-signed)
	NoiseGroupUpdate    NoisePayloadType = 0x07 // group key rotation / roster change
	NoiseVoiceFrame     NoisePayloadType = 0x08 // private push-to-talk burst packet
	NoiseRecognition    NoisePayloadType = 0x30 // privacy-mode contact pairing
	NoiseOfflineKey     NoisePayloadType = 0x31 // key to reach the sender with while it is offline
	NoiseOfflineKeyAck  NoisePayloadType = 0x32 // generation [8] of the offline key received
	NoisePrivateFile    NoisePayloadType = 0x20 // File TLV
	NoiseFileOffer      NoisePayloadType = 0x21 // FileOffer: a file that follows in parts
	NoiseFilePart       NoisePayloadType = 0x22 // transfer ID, part number, data
	NoiseFileAck        NoisePayloadType = 0x23 // FileAck: what has arrived
	NoisePing           NoisePayloadType = 0x40 // nonce [8], any ballast
	NoisePong           NoisePayloadType = 0x41 // the ping's nonce
	NoiseAppData        NoisePayloadType = 0x7F // opaque application bytes
)

// EncodeNoisePayload prefixes data with its type.
func EncodeNoisePayload(t NoisePayloadType, data []byte) []byte {
	out := make([]byte, 0, 1+len(data))
	out = append(out, uint8(t))
	return append(out, data...)
}

// DecodeNoisePayload splits a decrypted payload into type and data.
func DecodeNoisePayload(b []byte) (NoisePayloadType, []byte, error) {
	if len(b) == 0 {
		return 0, nil, ErrShort
	}
	return NoisePayloadType(b[0]), b[1:], nil
}

const (
	tlvPMID      = 0x00
	tlvPMContent = 0x01
)

// PrivateMessage is a direct chat message.
type PrivateMessage struct {
	ID      string
	Content string
}

// Encode encodes the private message TLV.
func (m *PrivateMessage) Encode() ([]byte, error) {
	w := newTLV(2)
	if err := w.add(tlvPMID, []byte(m.ID)); err != nil {
		return nil, err
	}
	if err := w.add(tlvPMContent, []byte(m.Content)); err != nil {
		return nil, err
	}
	return w.bytes(), nil
}

// DecodePrivateMessage parses a private message TLV.
func DecodePrivateMessage(b []byte) (*PrivateMessage, error) {
	m := &PrivateMessage{}
	var haveID, haveContent bool
	err := readTLV(b, 2, func(t uint8, v []byte) error {
		switch t {
		case tlvPMID:
			m.ID, haveID = string(v), true
		case tlvPMContent:
			m.Content, haveContent = string(v), true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !haveID || !haveContent {
		return nil, errors.New("protocol: private message missing fields")
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// Files (TypeFileTransfer payload, or NoisePrivateFile data)

const (
	tlvFileName    = 0x01
	tlvFileMIME    = 0x02
	tlvFileContent = 0x03
	tlvFileID      = 0x04
	tlvFileMeta    = 0x05
)

// MaxFileSize bounds file transfers.
const MaxFileSize = 1 << 20

// MaxFileMeta bounds File.Meta.
const MaxFileMeta = 1024

// File is a named binary blob.
type File struct {
	ID      string
	Name    string
	MIME    string
	Content []byte
	// Meta is what the application says about the file (at most MaxFileMeta
	// bytes: a picture's dimensions and a tiny preview, say). Of a file sent
	// in parts it comes first, before the content.
	Meta []byte
}

// Encode encodes the file TLV (4-byte lengths).
func (f *File) Encode() ([]byte, error) {
	if len(f.Content) > MaxFileSize || len(f.Meta) > MaxFileMeta {
		return nil, ErrTooLarge
	}
	w := newTLV(4)
	if len(f.Meta) > 0 {
		if err := w.add(tlvFileMeta, f.Meta); err != nil {
			return nil, err
		}
	}
	for _, e := range []struct {
		t uint8
		v []byte
	}{
		{tlvFileID, []byte(f.ID)},
		{tlvFileName, []byte(f.Name)},
		{tlvFileMIME, []byte(f.MIME)},
		{tlvFileContent, f.Content},
	} {
		if err := w.add(e.t, e.v); err != nil {
			return nil, err
		}
	}
	return w.bytes(), nil
}

// DecodeFile parses a file TLV.
func DecodeFile(b []byte) (*File, error) {
	f := &File{}
	var have bool
	err := readTLV(b, 4, func(t uint8, v []byte) error {
		switch t {
		case tlvFileID:
			f.ID = string(v)
		case tlvFileName:
			f.Name = string(v)
		case tlvFileMIME:
			f.MIME = string(v)
		case tlvFileMeta:
			if len(v) > MaxFileMeta {
				return ErrTooLarge
			}
			f.Meta = append([]byte(nil), v...)
		case tlvFileContent:
			if len(v) > MaxFileSize {
				return ErrTooLarge
			}
			f.Content, have = append([]byte(nil), v...), true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !have {
		return nil, errors.New("protocol: file missing content")
	}
	return f, nil
}

// ---------------------------------------------------------------------------
// Handshake (TypeNoiseHandshake payload)

// HandshakeMessage wraps one pqXX handshake message with its step number
// (1..4) so receivers can tell initiation from responses.
type HandshakeMessage struct {
	Step uint8
	Data []byte
}

// Encode encodes the handshake wrapper.
func (h *HandshakeMessage) Encode() []byte {
	return append([]byte{h.Step}, h.Data...)
}

// DecodeHandshakeMessage parses a handshake wrapper.
func DecodeHandshakeMessage(b []byte) (*HandshakeMessage, error) {
	if len(b) < 2 {
		return nil, ErrShort
	}
	return &HandshakeMessage{Step: b[0], Data: append([]byte(nil), b[1:]...)}, nil
}
