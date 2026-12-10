package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
)

// AnnounceV2 is identity-free presence for privacy mode. It carries no
// nickname, no public keys and no signature: only an epoch, a block of
// pairwise recognition tags (padded with random tags to hide how many
// contacts the sender has), the sender's neighbours (ephemeral addresses)
// and capabilities. A contact holding the pairwise secret recognises the
// sender with
//
//	tag = HMAC-SHA256(secret, "bitchat-pq/v1/tag" || epoch || address || timestamp)[0:8]
//
// The packet timestamp is part of the tag, so a recorded presence packet
// cannot be re-sent later with a fresh timestamp.
//
// Payload: version u8 (1) || epoch u32 || caps u64 || tagCount u8 ||
// tags (8 each) || neighborCount u8 || neighbours (8 each)
type AnnounceV2 struct {
	Epoch        uint32
	Capabilities uint64
	Tags         [][8]byte
	Neighbors    []PeerID
}

// AnnounceV2TagBlock is the tag padding granularity.
const AnnounceV2TagBlock = 16

// RecognitionTag computes the tag a contact holding secret expects in a
// presence packet sent from addr with packet timestamp ts.
func RecognitionTag(secret []byte, epoch uint32, addr PeerID, ts uint64) [8]byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("bitchat-pq/v1/tag"))
	m.Write(binary.BigEndian.AppendUint32(nil, epoch))
	m.Write(addr[:])
	m.Write(binary.BigEndian.AppendUint64(nil, ts))
	var t [8]byte
	copy(t[:], m.Sum(nil))
	return t
}

// PadTags pads tags with random filler to a multiple of AnnounceV2TagBlock
// (max 255) and shuffles them.
func PadTags(tags [][8]byte) [][8]byte {
	n := max(AnnounceV2TagBlock, (len(tags)+AnnounceV2TagBlock-1)/AnnounceV2TagBlock*AnnounceV2TagBlock)
	n = min(n, 255)
	out := slices.Clone(tags)
	if len(out) > n {
		out = out[:n]
	}
	for len(out) < n {
		var t [8]byte
		rand.Read(t[:])
		out = append(out, t)
	}
	// Fisher-Yates with crypto randomness.
	for i := len(out) - 1; i > 0; i-- {
		var b [4]byte
		rand.Read(b[:])
		j := int(binary.BigEndian.Uint32(b[:]) % uint32(i+1))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// Encode encodes the announce.
func (a *AnnounceV2) Encode() ([]byte, error) {
	if len(a.Tags) > 255 || len(a.Neighbors) > 255 {
		return nil, ErrTooLarge
	}
	b := []byte{1}
	b = binary.BigEndian.AppendUint32(b, a.Epoch)
	b = binary.BigEndian.AppendUint64(b, a.Capabilities)
	b = append(b, uint8(len(a.Tags)))
	for _, t := range a.Tags {
		b = append(b, t[:]...)
	}
	b = append(b, uint8(len(a.Neighbors)))
	for _, nb := range a.Neighbors {
		b = append(b, nb[:]...)
	}
	return b, nil
}

// DecodeAnnounceV2 parses the announce.
func DecodeAnnounceV2(b []byte) (*AnnounceV2, error) {
	if len(b) < 15 || b[0] != 1 {
		return nil, ErrMalformed
	}
	a := &AnnounceV2{Epoch: binary.BigEndian.Uint32(b[1:]), Capabilities: binary.BigEndian.Uint64(b[5:])}
	off := 13
	nt := int(b[off])
	off++
	if off+nt*8+1 > len(b) {
		return nil, ErrMalformed
	}
	for range nt {
		var t [8]byte
		copy(t[:], b[off:])
		a.Tags = append(a.Tags, t)
		off += 8
	}
	nn := int(b[off])
	off++
	if off+nn*PeerIDSize != len(b) {
		return nil, ErrMalformed
	}
	for range nn {
		var id PeerID
		copy(id[:], b[off:])
		a.Neighbors = append(a.Neighbors, id)
		off += PeerIDSize
	}
	return a, nil
}

// Recognition is the NoiseRecognition payload: the secret a privacy-mode
// node uses to make recognition tags for this contact, plus its nickname
// (which its announces no longer carry).
type Recognition struct {
	Secret   []byte // 32 bytes
	Nickname string
}

// Encode encodes the recognition payload.
func (r *Recognition) Encode() ([]byte, error) {
	if len(r.Secret) != 32 || len(r.Nickname) > MaxNicknameLen {
		return nil, ErrMalformed
	}
	w := newTLV(2)
	w.add(0x01, r.Secret)
	w.add(0x02, []byte(r.Nickname))
	return w.bytes(), nil
}

// DecodeRecognition parses the recognition payload.
func DecodeRecognition(b []byte) (*Recognition, error) {
	r := &Recognition{}
	err := readTLV(b, 2, func(t uint8, v []byte) error {
		switch t {
		case 0x01:
			r.Secret = append([]byte(nil), v...)
		case 0x02:
			if len(v) > MaxNicknameLen {
				return ErrMalformed
			}
			r.Nickname = string(v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(r.Secret) != 32 {
		return nil, errors.New("protocol: recognition secret missing")
	}
	return r, nil
}
