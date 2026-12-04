package protocol

import (
	"encoding/binary"
)

// Post-quantum key sizes (FIPS 203 / FIPS 204), fixed on the wire.
const (
	KEMPublicKeySize  = 1184 // ML-KEM-768 encapsulation key
	KEMCiphertextSize = 1088 // ML-KEM-768 ciphertext
	DSAPublicKeySize  = 1952 // ML-DSA-65 public key
)

// Capability bits advertised in announces.
const (
	CapCourier uint64 = 1 << 0 // stores and forwards envelopes for offline peers
	CapRelay   uint64 = 1 << 1 // always-on public relay (internet bridge)
)

// Courier envelope kinds (first payload byte of TypeCourierEnvelope).
const (
	CourierDeposit  = 0x01 // sender -> recipient (signed by sender, stored by couriers)
	CourierDelivery = 0x02 // courier -> recipient, wrapping a deposit frame
)

// CourierEnvelope is a message sealed to the recipient's static ML-KEM key
// so it can be delivered while the recipient is offline. The enclosing
// packet (Sender = sender identity, Recipient = recipient identity) is
// signed by the sender with ML-DSA; the sender's public keys travel with it
// so the recipient can verify it without ever having met the sender.
//
//	0x01 || id [16] || expiry u64 (ms) || senderKEM [1184] || senderDSA [1952] ||
//	kemCiphertext [1088] || ChaCha20-Poly1305 ciphertext
type CourierEnvelope struct {
	ID            [16]byte
	Expiry        uint64
	SenderKEM     []byte
	SenderDSA     []byte
	KEMCiphertext []byte
	Ciphertext    []byte
}

const courierFixed = 1 + 16 + 8 + KEMPublicKeySize + DSAPublicKeySize + KEMCiphertextSize

// Encode encodes a deposit payload.
func (e *CourierEnvelope) Encode() ([]byte, error) {
	if len(e.SenderKEM) != KEMPublicKeySize || len(e.SenderDSA) != DSAPublicKeySize || len(e.KEMCiphertext) != KEMCiphertextSize {
		return nil, ErrMalformed
	}
	b := make([]byte, 0, courierFixed+len(e.Ciphertext))
	b = append(b, CourierDeposit)
	b = append(b, e.ID[:]...)
	b = binary.BigEndian.AppendUint64(b, e.Expiry)
	b = append(b, e.SenderKEM...)
	b = append(b, e.SenderDSA...)
	b = append(b, e.KEMCiphertext...)
	return append(b, e.Ciphertext...), nil
}

// DecodeCourierEnvelope parses a deposit payload.
func DecodeCourierEnvelope(b []byte) (*CourierEnvelope, error) {
	if len(b) < courierFixed+16 || b[0] != CourierDeposit {
		return nil, ErrMalformed
	}
	e := &CourierEnvelope{}
	off := 1
	copy(e.ID[:], b[off:])
	off += 16
	e.Expiry = binary.BigEndian.Uint64(b[off:])
	off += 8
	take := func(n int) []byte {
		v := append([]byte(nil), b[off:off+n]...)
		off += n
		return v
	}
	e.SenderKEM = take(KEMPublicKeySize)
	e.SenderDSA = take(DSAPublicKeySize)
	e.KEMCiphertext = take(KEMCiphertextSize)
	e.Ciphertext = append([]byte(nil), b[off:]...)
	return e, nil
}

// EncodeCourierDelivery wraps a complete deposit frame for delivery.
func EncodeCourierDelivery(depositFrame []byte) []byte {
	return append([]byte{CourierDelivery}, depositFrame...)
}
