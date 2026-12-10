package protocol

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// Packet is a decoded bitchat-pq frame.
type Packet struct {
	Type      MessageType
	TTL       uint8
	Timestamp uint64 // milliseconds since the Unix epoch
	Sender    PeerID
	Recipient *PeerID  // nil for broadcast
	Route     []PeerID // optional source route (intermediate hops)
	Payload   []byte
	Signature []byte // nil or exactly SignatureSize bytes
}

// IsBroadcast reports whether the packet has no recipient.
func (p *Packet) IsBroadcast() bool { return p.Recipient == nil }

// IsFor reports whether the packet is addressed to id.
func (p *Packet) IsFor(id PeerID) bool { return p.Recipient != nil && *p.Recipient == id }

// EncodeOptions control optional encoding transforms.
type EncodeOptions struct {
	// Pad applies block padding (256-byte buckets up to 2048) to hide
	// message length.
	Pad bool
	// Compress applies raw DEFLATE when it shrinks the payload.
	Compress bool
}

// Marshal encodes the packet for the wire with padding and compression.
func (p *Packet) Marshal() ([]byte, error) {
	return p.Encode(EncodeOptions{Pad: true, Compress: true})
}

// SigningBytes returns the canonical bytes covered by the packet signature:
// the packet encoded with TTL = 0, no signature, no compression and no
// padding. TTL is excluded because relays decrement it.
func (p *Packet) SigningBytes() ([]byte, error) {
	c := *p
	c.TTL = 0
	c.Signature = nil
	return c.Encode(EncodeOptions{})
}

// Encode encodes the packet.
func (p *Packet) Encode(opts EncodeOptions) ([]byte, error) {
	if p.Signature != nil && len(p.Signature) != SignatureSize {
		return nil, fmt.Errorf("protocol: signature must be %d bytes, got %d", SignatureSize, len(p.Signature))
	}
	if len(p.Route) > 255 {
		return nil, fmt.Errorf("protocol: route too long (%d hops)", len(p.Route))
	}
	if len(p.Payload) > MaxPayloadSize {
		return nil, ErrTooLarge
	}

	payload := p.Payload
	compressed := false
	if opts.Compress && p.Type.compressible() && len(payload) >= compressionThreshold {
		if c, ok := deflate(payload); ok && len(c)+4 < len(payload) {
			payload = c
			compressed = true
		}
	}

	payloadLen := len(payload)
	if compressed {
		payloadLen += 4 // original size prefix
	}

	size := HeaderSize + PeerIDSize + payloadLen
	if p.Recipient != nil {
		size += PeerIDSize
	}
	if len(p.Route) > 0 {
		size += 1 + len(p.Route)*PeerIDSize
	}
	if p.Signature != nil {
		size += SignatureSize
	}
	if size > MaxFrameSize {
		return nil, ErrTooLarge
	}

	buf := make([]byte, 0, size+255)
	var flags uint8
	if p.Recipient != nil {
		flags |= FlagHasRecipient
	}
	if p.Signature != nil {
		flags |= FlagHasSignature
	}
	if compressed {
		flags |= FlagIsCompressed
	}
	if len(p.Route) > 0 {
		flags |= FlagHasRoute
	}

	buf = append(buf, Version, uint8(p.Type), p.TTL)
	buf = binary.BigEndian.AppendUint64(buf, p.Timestamp)
	buf = append(buf, flags)
	buf = binary.BigEndian.AppendUint32(buf, uint32(payloadLen))
	buf = append(buf, p.Sender[:]...)
	if p.Recipient != nil {
		buf = append(buf, p.Recipient[:]...)
	}
	if len(p.Route) > 0 {
		buf = append(buf, uint8(len(p.Route)))
		for _, hop := range p.Route {
			buf = append(buf, hop[:]...)
		}
	}
	if compressed {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(p.Payload)))
	}
	buf = append(buf, payload...)
	if p.Signature != nil {
		buf = append(buf, p.Signature...)
	}
	if opts.Pad {
		buf = Pad(buf)
	}
	return buf, nil
}

// Decode parses a wire frame, transparently removing padding and
// decompressing the payload.
func Decode(frame []byte) (*Packet, error) {
	p, err := decode(frame)
	if err == nil {
		return p, nil
	}
	if n, ok := unpaddedLen(frame); ok {
		if p2, err2 := decode(frame[:n]); err2 == nil {
			return p2, nil
		}
	}
	return nil, err
}

func decode(b []byte) (*Packet, error) {
	if len(b) < HeaderSize+PeerIDSize {
		return nil, ErrShort
	}
	if b[offVersion] != Version {
		return nil, ErrVersion
	}
	if len(b) > MaxFrameSize {
		return nil, ErrTooLarge
	}
	p := &Packet{
		Type:      MessageType(b[offType]),
		TTL:       b[offTTL],
		Timestamp: binary.BigEndian.Uint64(b[offTimestamp:]),
	}
	flags := b[offFlags]
	payloadLen := int(binary.BigEndian.Uint32(b[offLength:]))
	if payloadLen > MaxFrameSize {
		return nil, ErrTooLarge
	}

	off := HeaderSize
	copy(p.Sender[:], b[off:off+PeerIDSize])
	off += PeerIDSize

	if flags&FlagHasRecipient != 0 {
		if off+PeerIDSize > len(b) {
			return nil, ErrMalformed
		}
		var r PeerID
		copy(r[:], b[off:off+PeerIDSize])
		p.Recipient = &r
		off += PeerIDSize
	}
	if flags&FlagHasRoute != 0 {
		if off >= len(b) {
			return nil, ErrMalformed
		}
		n := int(b[off])
		off++
		if off+n*PeerIDSize > len(b) {
			return nil, ErrMalformed
		}
		if n > 0 {
			p.Route = make([]PeerID, n)
			for i := range p.Route {
				copy(p.Route[i][:], b[off:off+PeerIDSize])
				off += PeerIDSize
			}
		}
	}

	if off+payloadLen > len(b) {
		return nil, ErrMalformed
	}
	raw := b[off : off+payloadLen]
	off += payloadLen
	if flags&FlagIsCompressed != 0 {
		if len(raw) <= 4 {
			return nil, ErrCompression
		}
		orig := int(binary.BigEndian.Uint32(raw))
		comp := raw[4:]
		if orig > MaxPayloadSize || orig > len(comp)*maxDeflateRatio {
			return nil, ErrCompression
		}
		out, err := inflate(comp, orig)
		if err != nil {
			return nil, err
		}
		p.Payload = out
	} else {
		p.Payload = append([]byte(nil), raw...)
	}

	if flags&FlagHasSignature != 0 {
		if off+SignatureSize > len(b) {
			return nil, ErrMalformed
		}
		p.Signature = append([]byte(nil), b[off:off+SignatureSize]...)
		off += SignatureSize
	}
	if off != len(b) {
		return nil, ErrMalformed
	}
	return p, nil
}

// FrameTTL returns the TTL byte of an encoded frame without decoding it.
func FrameTTL(frame []byte) uint8 {
	if len(frame) <= offTTL {
		return 0
	}
	return frame[offTTL]
}

// WithTTL returns a copy of an encoded frame with its TTL byte replaced.
// Relays use this to forward a frame byte-for-byte (preserving compression,
// padding and signature) while decrementing TTL.
func WithTTL(frame []byte, ttl uint8) []byte {
	out := append([]byte(nil), frame...)
	if len(out) > offTTL {
		out[offTTL] = ttl
	}
	return out
}

// FrameID returns a stable 16-byte identifier for an encoded frame that is
// invariant under relaying (the TTL byte is excluded). It is used for
// duplicate suppression.
func FrameID(frame []byte) [16]byte {
	h := sha256.New()
	if len(frame) > offTTL {
		h.Write(frame[:offTTL])
		h.Write(frame[offTTL+1:])
	} else {
		h.Write(frame)
	}
	var id [16]byte
	copy(id[:], h.Sum(nil))
	return id
}

// ContentID identifies a packet by what it says rather than by how it is
// encoded: it hashes the canonical signing bytes (TTL 0, no compression, no
// padding) plus whether the packet is signed.
//
// FrameID covers the exact bytes on the wire, which anyone can change
// without touching the signed content (append valid padding, recompress),
// so it cannot tell that two frames carry the same message. ContentID can.
// Signed and unsigned copies deliberately get different IDs: otherwise an
// unsigned copy sent first would suppress the signed original.
func ContentID(p *Packet) ([16]byte, error) {
	var id [16]byte
	b, err := p.SigningBytes()
	if err != nil {
		return id, err
	}
	h := sha256.New()
	h.Write([]byte("bitchat-pq/v1/content"))
	if len(p.Signature) > 0 {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	h.Write(b)
	copy(id[:], h.Sum(nil))
	return id, nil
}

func deflate(in []byte) ([]byte, bool) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return nil, false
	}
	if _, err := w.Write(in); err != nil {
		return nil, false
	}
	if err := w.Close(); err != nil {
		return nil, false
	}
	return buf.Bytes(), true
}

func inflate(in []byte, size int) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(in))
	defer r.Close()
	out := make([]byte, size)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, ErrCompression
	}
	// The stream must end exactly at the declared size.
	var one [1]byte
	if n, _ := r.Read(one[:]); n != 0 {
		return nil, ErrCompression
	}
	return out, nil
}
