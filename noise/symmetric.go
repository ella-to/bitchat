// Package noise implements the bitchat-pq session layer: a KEM-based Noise
// handshake (pattern "pqXX", after Angel et al., "Post Quantum Noise", CCS
// 2022) instantiated with ML-KEM-768, ChaCha20-Poly1305 and SHA-256, with
// explicit ML-DSA-65 identity binding, followed by a reorder-tolerant
// transport cipher.
//
// Protocol name: Noise_pqXX_MLKEM768_ChaChaPoly_SHA256
//
//	pqXX:
//	  -> e
//	  <- ekem, s, [sig]
//	  -> skem, s, [sig]
//	  <- skem
//
// See docs/PROTOCOL.md for the exact message layout.
package noise

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

// ProtocolName is mixed into the initial handshake hash.
const ProtocolName = "Noise_pqXX_MLKEM768_ChaChaPoly_SHA256"

const (
	hashLen = sha256.Size
	keyLen  = chacha20poly1305.KeySize
	tagLen  = chacha20poly1305.Overhead
)

var (
	ErrDecrypt      = errors.New("noise: decryption failed")
	ErrNonceExhaust = errors.New("noise: nonce space exhausted")
)

// cipherState is the Noise CipherState with an implicit counter nonce.
type cipherState struct {
	aead cipher.AEAD
	n    uint64
}

func (c *cipherState) init(k []byte) {
	a, err := chacha20poly1305.New(k)
	if err != nil {
		panic(err) // key length is always correct
	}
	c.aead, c.n = a, 0
}

func (c *cipherState) hasKey() bool { return c.aead != nil }

func nonce(n uint64) []byte {
	var b [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(b[4:], n)
	return b[:]
}

func (c *cipherState) encrypt(ad, pt []byte) ([]byte, error) {
	if !c.hasKey() {
		return append([]byte(nil), pt...), nil
	}
	if c.n == math.MaxUint64 {
		return nil, ErrNonceExhaust
	}
	out := c.aead.Seal(nil, nonce(c.n), pt, ad)
	c.n++
	return out, nil
}

func (c *cipherState) decrypt(ad, ct []byte) ([]byte, error) {
	if !c.hasKey() {
		return append([]byte(nil), ct...), nil
	}
	if c.n == math.MaxUint64 {
		return nil, ErrNonceExhaust
	}
	out, err := c.aead.Open(nil, nonce(c.n), ct, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	c.n++
	return out, nil
}

// symmetricState is the Noise SymmetricState.
type symmetricState struct {
	cs cipherState
	ck [hashLen]byte
	h  [hashLen]byte
}

func newSymmetricState(prologue []byte) *symmetricState {
	s := &symmetricState{}
	if len(ProtocolName) <= hashLen {
		copy(s.h[:], ProtocolName)
	} else {
		s.h = sha256.Sum256([]byte(ProtocolName))
	}
	s.ck = s.h
	s.mixHash(prologue)
	return s
}

func (s *symmetricState) mixHash(data []byte) {
	h := sha256.New()
	h.Write(s.h[:])
	h.Write(data)
	h.Sum(s.h[:0])
}

func (s *symmetricState) mixKey(ikm []byte) {
	ck, k := hkdf2(s.ck[:], ikm)
	s.ck = ck
	s.cs.init(k[:keyLen])
}

func (s *symmetricState) encryptAndHash(pt []byte) ([]byte, error) {
	ct, err := s.cs.encrypt(s.h[:], pt)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return ct, nil
}

func (s *symmetricState) decryptAndHash(ct []byte) ([]byte, error) {
	pt, err := s.cs.decrypt(s.h[:], ct)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return pt, nil
}

// split derives the two transport keys (initiator->responder,
// responder->initiator).
func (s *symmetricState) split() (k1, k2 [hashLen]byte) {
	return hkdf2(s.ck[:], nil)
}

// hkdf2 is the Noise HKDF with two outputs.
func hkdf2(chainingKey, ikm []byte) (out1, out2 [hashLen]byte) {
	m := hmac.New(sha256.New, chainingKey)
	m.Write(ikm)
	temp := m.Sum(nil)

	m = hmac.New(sha256.New, temp)
	m.Write([]byte{0x01})
	m.Sum(out1[:0])

	m = hmac.New(sha256.New, temp)
	m.Write(out1[:])
	m.Write([]byte{0x02})
	m.Sum(out2[:0])
	return
}
