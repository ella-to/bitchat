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
	// CapTransfer: takes files in acknowledged parts, and answers pings.
	// Every node has it.
	CapTransfer uint64 = 1 << 2
)

// Courier envelope kinds (first payload byte of TypeCourierEnvelope).
const (
	CourierDeposit  = 0x01 // sender -> recipient (signed by sender, stored by couriers)
	CourierDelivery = 0x02 // courier -> recipient, wrapping a deposit frame
	CourierSealed   = 0x03 // sender -> recipient under a forward-secret offline key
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

// SealedEnvelope is an offline message encrypted under an offline key the
// recipient handed the sender during a live session (NoiseOfflineKey). The
// key ratchets forward every hour and old steps are erased, so a message
// can no longer be decrypted once it is older than the recipient's
// retention window, whatever keys are stolen later (forward secrecy).
//
// Nothing public-key is needed: the offline key authenticates the sender,
// so there are no sender keys and no signature, and the enclosing packet is
// unsigned.
//
//	0x03 || id [16] || expiry u64 (ms) || generation [8] || epoch u32 ||
//	nonce [24] || XChaCha20-Poly1305 ciphertext
type SealedEnvelope struct {
	ID         [16]byte
	Expiry     uint64
	Generation [8]byte // which offline key (public identifier)
	Epoch      uint32  // hours since the Unix epoch: which ratchet step
	Nonce      [24]byte
	Ciphertext []byte
}

const sealedHeader = 1 + 16 + 8 + 8 + 4

// Header returns the authenticated header bytes (everything before the
// nonce).
func (e *SealedEnvelope) Header() []byte {
	b := make([]byte, 0, sealedHeader)
	b = append(b, CourierSealed)
	b = append(b, e.ID[:]...)
	b = binary.BigEndian.AppendUint64(b, e.Expiry)
	b = append(b, e.Generation[:]...)
	return binary.BigEndian.AppendUint32(b, e.Epoch)
}

// Encode encodes a sealed deposit payload.
func (e *SealedEnvelope) Encode() []byte {
	b := e.Header()
	b = append(b, e.Nonce[:]...)
	return append(b, e.Ciphertext...)
}

// DecodeSealedEnvelope parses a sealed deposit payload.
func DecodeSealedEnvelope(b []byte) (*SealedEnvelope, error) {
	if len(b) < sealedHeader+24+16 || b[0] != CourierSealed {
		return nil, ErrMalformed
	}
	e := &SealedEnvelope{Expiry: binary.BigEndian.Uint64(b[17:]), Epoch: binary.BigEndian.Uint32(b[33:])}
	copy(e.ID[:], b[1:17])
	copy(e.Generation[:], b[25:33])
	copy(e.Nonce[:], b[sealedHeader:])
	e.Ciphertext = append([]byte(nil), b[sealedHeader+24:]...)
	return e, nil
}

// OfflineKey is the NoiseOfflineKey payload: the offline key its sender
// wants to be reached with while it is away, as the chain key at a given
// hour (so it can be sent again later, after the chain moved on).
//
//	generation [8] || epoch u32 || chainKey [32]
//
// The receiver answers with NoiseOfflineKeyAck carrying the generation; the
// key is re-sent until that arrives.
type OfflineKey struct {
	Generation [8]byte
	Epoch      uint32
	Key        []byte
}

// Encode encodes the payload.
func (k *OfflineKey) Encode() ([]byte, error) {
	if len(k.Key) != 32 {
		return nil, ErrMalformed
	}
	b := append([]byte(nil), k.Generation[:]...)
	b = binary.BigEndian.AppendUint32(b, k.Epoch)
	return append(b, k.Key...), nil
}

// DecodeOfflineKey parses the payload.
func DecodeOfflineKey(b []byte) (*OfflineKey, error) {
	if len(b) != 44 {
		return nil, ErrMalformed
	}
	k := &OfflineKey{Epoch: binary.BigEndian.Uint32(b[8:]), Key: append([]byte(nil), b[12:]...)}
	copy(k.Generation[:], b[:8])
	return k, nil
}
