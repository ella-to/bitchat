package protocol

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"
)

// GroupID identifies a private group.
type GroupID [16]byte

func (g GroupID) String() string { return hex.EncodeToString(g[:]) }

// ParseGroupID parses a hex group ID.
func ParseGroupID(s string) (GroupID, error) {
	var g GroupID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(g) {
		return g, fmt.Errorf("protocol: invalid group id %q", s)
	}
	copy(g[:], b)
	return g, nil
}

// MaxGroupMembers bounds a group roster.
const MaxGroupMembers = 256

// GroupState is the roster of a group, maintained by its creator.
type GroupState struct {
	ID      GroupID
	Name    string
	Creator PeerID // stable identity
	Epoch   uint32 // incremented on every key rotation
	Members []PeerID
}

const (
	tlvGroupID      = 0x01
	tlvGroupName    = 0x02
	tlvGroupCreator = 0x03
	tlvGroupEpoch   = 0x04
	tlvGroupMembers = 0x05
	tlvGroupState   = 0x10
	tlvGroupKey     = 0x11
)

// Encode encodes the state TLV.
func (s *GroupState) Encode() ([]byte, error) {
	if len(s.Members) > MaxGroupMembers || len(s.Name) > 128 || !utf8.ValidString(s.Name) {
		return nil, ErrMalformed
	}
	w := newTLV(2)
	members := make([]byte, 0, len(s.Members)*PeerIDSize)
	for _, m := range s.Members {
		members = append(members, m[:]...)
	}
	for _, e := range []struct {
		t uint8
		v []byte
	}{
		{tlvGroupID, s.ID[:]},
		{tlvGroupName, []byte(s.Name)},
		{tlvGroupCreator, s.Creator[:]},
		{tlvGroupEpoch, binary.BigEndian.AppendUint32(nil, s.Epoch)},
		{tlvGroupMembers, members},
	} {
		if err := w.add(e.t, e.v); err != nil {
			return nil, err
		}
	}
	return w.bytes(), nil
}

// DecodeGroupState parses a state TLV.
func DecodeGroupState(b []byte) (*GroupState, error) {
	s := &GroupState{}
	var have int
	err := readTLV(b, 2, func(t uint8, v []byte) error {
		switch t {
		case tlvGroupID:
			if len(v) != len(s.ID) {
				return ErrMalformed
			}
			copy(s.ID[:], v)
			have |= 1
		case tlvGroupName:
			if !utf8.Valid(v) {
				return ErrMalformed
			}
			s.Name = string(v)
		case tlvGroupCreator:
			if len(v) != PeerIDSize {
				return ErrMalformed
			}
			copy(s.Creator[:], v)
			have |= 2
		case tlvGroupEpoch:
			if len(v) != 4 {
				return ErrMalformed
			}
			s.Epoch = binary.BigEndian.Uint32(v)
			have |= 4
		case tlvGroupMembers:
			if len(v)%PeerIDSize != 0 || len(v)/PeerIDSize > MaxGroupMembers {
				return ErrMalformed
			}
			for i := 0; i < len(v); i += PeerIDSize {
				var m PeerID
				copy(m[:], v[i:])
				s.Members = append(s.Members, m)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if have != 7 {
		return nil, errors.New("protocol: group state missing fields")
	}
	return s, nil
}

// Has reports whether id is a member.
func (s *GroupState) Has(id PeerID) bool { return slices.Contains(s.Members, id) }

// GroupKeyMessage is the payload of NoiseGroupInvite / NoiseGroupUpdate:
// the roster plus the group key for its epoch. Key is empty in the update
// sent to a member who was removed.
type GroupKeyMessage struct {
	State *GroupState
	Key   []byte
}

// Encode encodes the message.
func (m *GroupKeyMessage) Encode() ([]byte, error) {
	st, err := m.State.Encode()
	if err != nil {
		return nil, err
	}
	w := newTLV(2)
	if err := w.add(tlvGroupState, st); err != nil {
		return nil, err
	}
	if len(m.Key) > 0 {
		if err := w.add(tlvGroupKey, m.Key); err != nil {
			return nil, err
		}
	}
	return w.bytes(), nil
}

// DecodeGroupKeyMessage parses the message.
func DecodeGroupKeyMessage(b []byte) (*GroupKeyMessage, error) {
	m := &GroupKeyMessage{}
	err := readTLV(b, 2, func(t uint8, v []byte) error {
		switch t {
		case tlvGroupState:
			s, err := DecodeGroupState(v)
			if err != nil {
				return err
			}
			m.State = s
		case tlvGroupKey:
			if len(v) != 32 {
				return ErrMalformed
			}
			m.Key = append([]byte(nil), v...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if m.State == nil {
		return nil, errors.New("protocol: group message missing state")
	}
	return m, nil
}

// GroupMessageHeaderSize is groupID(16) + epoch(4) + nonce(24).
const GroupMessageHeaderSize = 16 + 4 + 24

// GroupCiphertext is the payload of TypeGroupMessage:
// groupID || epoch u32 || nonce [24] || XChaCha20-Poly1305 ciphertext.
type GroupCiphertext struct {
	Group      GroupID
	Epoch      uint32
	Nonce      [24]byte
	Ciphertext []byte
}

// Encode encodes the group message payload.
func (g *GroupCiphertext) Encode() []byte {
	b := make([]byte, 0, GroupMessageHeaderSize+len(g.Ciphertext))
	b = append(b, g.Group[:]...)
	b = binary.BigEndian.AppendUint32(b, g.Epoch)
	b = append(b, g.Nonce[:]...)
	return append(b, g.Ciphertext...)
}

// DecodeGroupCiphertext parses the group message payload.
func DecodeGroupCiphertext(b []byte) (*GroupCiphertext, error) {
	if len(b) < GroupMessageHeaderSize+16 {
		return nil, ErrShort
	}
	g := &GroupCiphertext{Epoch: binary.BigEndian.Uint32(b[16:20])}
	copy(g.Group[:], b[:16])
	copy(g.Nonce[:], b[20:44])
	g.Ciphertext = append([]byte(nil), b[44:]...)
	return g, nil
}
