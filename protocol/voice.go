package protocol

import (
	"crypto/sha256"
	"encoding/binary"
)

// Voice bursts (push-to-talk).
//
// Audio is encoded by the application (e.g. Opus); bitchat only carries the
// opaque frames. A burst is a sequence of packets sharing a random burst ID:
//
//	burstID [8] || seq u16 || flags u8 || codec u8 || count u8 ||
//	count × (len u16 || frame) || [digest [32] if flags&VoiceFinal]
//
// Public bursts travel as TypeVoiceFrame; private ones inside the session
// as NoiseVoiceFrame. A public burst's final packet carries
// digest = SHA-256 chain over the bodies of packets 0..final-1 (in seq
// order) and is signed, so one ML-DSA signature authenticates the burst.

// VoiceFinal marks the last packet of a burst.
const VoiceFinal = 0x01

// Codec identifiers (informational; the app decides).
const (
	CodecOpus   = 1
	CodecCodec2 = 2
	CodecPCM16  = 3
)

// VoicePacket is one packet of a burst.
type VoicePacket struct {
	Burst  [8]byte
	Seq    uint16
	Flags  uint8
	Codec  uint8
	Frames [][]byte
	Digest [32]byte // final packets of public bursts
}

// Final reports whether this is the last packet.
func (v *VoicePacket) Final() bool { return v.Flags&VoiceFinal != 0 }

// Encode encodes the packet.
func (v *VoicePacket) Encode() ([]byte, error) {
	if len(v.Frames) > 255 {
		return nil, ErrTooLarge
	}
	b := make([]byte, 0, 13+len(v.Frames)*64)
	b = append(b, v.Burst[:]...)
	b = binary.BigEndian.AppendUint16(b, v.Seq)
	b = append(b, v.Flags, v.Codec, uint8(len(v.Frames)))
	for _, f := range v.Frames {
		if len(f) > 0xFFFF {
			return nil, ErrTooLarge
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
		b = append(b, f...)
	}
	if v.Final() {
		b = append(b, v.Digest[:]...)
	}
	return b, nil
}

// DecodeVoicePacket parses a voice packet.
func DecodeVoicePacket(b []byte) (*VoicePacket, error) {
	if len(b) < 13 {
		return nil, ErrShort
	}
	v := &VoicePacket{Seq: binary.BigEndian.Uint16(b[8:]), Flags: b[10], Codec: b[11]}
	copy(v.Burst[:], b[:8])
	count := int(b[12])
	off := 13
	for range count {
		if off+2 > len(b) {
			return nil, ErrMalformed
		}
		n := int(binary.BigEndian.Uint16(b[off:]))
		off += 2
		if off+n > len(b) {
			return nil, ErrMalformed
		}
		v.Frames = append(v.Frames, append([]byte(nil), b[off:off+n]...))
		off += n
	}
	if v.Final() {
		if off+32 > len(b) {
			return nil, ErrMalformed
		}
		copy(v.Digest[:], b[off:])
		off += 32
	}
	if off != len(b) {
		return nil, ErrMalformed
	}
	return v, nil
}

// VoiceDigest extends a burst digest with one packet body.
func VoiceDigest(prev [32]byte, body []byte) [32]byte {
	h := sha256.New()
	h.Write(prev[:])
	h.Write(body)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
