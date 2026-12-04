// Package identity manages a node's long-term post-quantum identity:
//
//   - an ML-DSA-65 (FIPS 204) signing key, used to sign announces and other
//     broadcast packets and to authenticate the session handshake, and
//   - an ML-KEM-768 (FIPS 203) static decapsulation key, used by the pqXX
//     handshake for implicit authentication and post-quantum key exchange.
//
// Both keys are derived deterministically from a single 32-byte master seed,
// so persisting an identity means persisting 32 bytes.
//
// Everything here is pure Go (standard library crypto/mldsa and crypto/mlkem).
package identity

import (
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"ella.to/bitchat/protocol"
)

// Sizes of the public key material.
const (
	SeedSize          = 32
	KEMPublicKeySize  = mlkem.EncapsulationKeySize768 // 1184
	SigningKeySize    = mldsa.MLDSA65PublicKeySize    // 1952
	SignatureSize     = mldsa.MLDSA65SignatureSize    // 3309
	FingerprintSize   = sha256.Size
	fingerprintDomain = "bitchat-pq/v1/fingerprint"
)

// Signature contexts (FIPS 204 context strings) give domain separation
// between the different things an identity signs.
const (
	ContextPacket    = "bitchat-pq/v1/packet"
	ContextHandshake = "bitchat-pq/v1/handshake"
)

func init() {
	if SignatureSize != protocol.SignatureSize || KEMPublicKeySize != protocol.KEMPublicKeySize ||
		SigningKeySize != protocol.DSAPublicKeySize || mlkem.CiphertextSize768 != protocol.KEMCiphertextSize {
		panic("identity: protocol key sizes do not match ML-KEM-768 / ML-DSA-65")
	}
}

// Identity is a node's private identity. It is safe for concurrent use.
type Identity struct {
	seed [SeedSize]byte
	dsa  *mldsa.PrivateKey
	kem  *mlkem.DecapsulationKey768
	pub  *PublicIdentity
}

// Generate creates a new random identity.
func Generate() (*Identity, error) {
	var seed [SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return FromSeed(seed[:])
}

// FromSeed deterministically derives an identity from a 32-byte seed.
func FromSeed(seed []byte) (*Identity, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("identity: seed must be %d bytes", SeedSize)
	}
	dsaSeed, err := hkdf.Key(sha256.New, seed, nil, "bitchat-pq/v1/ml-dsa-65", mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	kemSeed, err := hkdf.Key(sha256.New, seed, nil, "bitchat-pq/v1/ml-kem-768", mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), dsaSeed)
	if err != nil {
		return nil, fmt.Errorf("identity: ml-dsa: %w", err)
	}
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		return nil, fmt.Errorf("identity: ml-kem: %w", err)
	}
	id := &Identity{dsa: dsa, kem: kem}
	copy(id.seed[:], seed)
	id.pub, err = NewPublicIdentity(kem.EncapsulationKey().Bytes(), dsa.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return id, nil
}

// LoadOrCreate loads the identity seed stored at path, or creates a new
// identity and stores its seed there (mode 0600).
func LoadOrCreate(path string) (*Identity, error) {
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		seed, derr := hex.DecodeString(string(trimSpace(b)))
		if derr != nil || len(seed) != SeedSize {
			return nil, fmt.Errorf("identity: %s is not a valid identity file", path)
		}
		return FromSeed(seed)
	case errors.Is(err, os.ErrNotExist):
		id, err := Generate()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(hex.EncodeToString(id.seed[:])+"\n"), 0o600); err != nil {
			return nil, err
		}
		return id, nil
	default:
		return nil, err
	}
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

// Seed returns a copy of the 32-byte master seed. Keep it secret.
func (id *Identity) Seed() []byte { return append([]byte(nil), id.seed[:]...) }

// Public returns the public half of the identity.
func (id *Identity) Public() *PublicIdentity { return id.pub }

// PeerID returns the mesh peer ID of this identity.
func (id *Identity) PeerID() protocol.PeerID { return id.pub.PeerID() }

// Sign signs msg with ML-DSA-65 under the given context string. Signing is
// hedged (randomized) as recommended by FIPS 204.
func (id *Identity) Sign(context string, msg []byte) ([]byte, error) {
	return id.dsa.Sign(nil, msg, &mldsa.Options{Context: context})
}

// Decapsulate recovers an ML-KEM-768 shared secret sent to this identity's
// static key.
func (id *Identity) Decapsulate(ciphertext []byte) ([]byte, error) {
	return id.kem.Decapsulate(ciphertext)
}

// SignPacket signs p in place (sets p.Signature) over p.SigningBytes().
func (id *Identity) SignPacket(p *protocol.Packet) error {
	msg, err := p.SigningBytes()
	if err != nil {
		return err
	}
	sig, err := id.Sign(ContextPacket, msg)
	if err != nil {
		return err
	}
	p.Signature = sig
	return nil
}

// PublicIdentity is the public half of an identity.
type PublicIdentity struct {
	kemBytes []byte
	dsaBytes []byte
	kem      *mlkem.EncapsulationKey768
	dsa      *mldsa.PublicKey
	fp       [FingerprintSize]byte
}

// NewPublicIdentity parses public key encodings.
func NewPublicIdentity(kemKey, signingKey []byte) (*PublicIdentity, error) {
	if len(kemKey) != KEMPublicKeySize {
		return nil, fmt.Errorf("identity: ML-KEM-768 key must be %d bytes, got %d", KEMPublicKeySize, len(kemKey))
	}
	if len(signingKey) != SigningKeySize {
		return nil, fmt.Errorf("identity: ML-DSA-65 key must be %d bytes, got %d", SigningKeySize, len(signingKey))
	}
	kem, err := mlkem.NewEncapsulationKey768(kemKey)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	dsa, err := mldsa.NewPublicKey(mldsa.MLDSA65(), signingKey)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	p := &PublicIdentity{
		kemBytes: append([]byte(nil), kemKey...),
		dsaBytes: append([]byte(nil), signingKey...),
		kem:      kem,
		dsa:      dsa,
	}
	p.fp = Fingerprint(kemKey, signingKey)
	return p, nil
}

// Fingerprint computes the identity fingerprint:
// SHA-256(domain || kemKey || signingKey).
func Fingerprint(kemKey, signingKey []byte) [FingerprintSize]byte {
	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(kemKey)
	h.Write(signingKey)
	var fp [FingerprintSize]byte
	copy(fp[:], h.Sum(nil))
	return fp
}

// KEMKey returns the ML-KEM-768 encapsulation key encoding.
func (p *PublicIdentity) KEMKey() []byte { return p.kemBytes }

// SigningKey returns the ML-DSA-65 public key encoding.
func (p *PublicIdentity) SigningKey() []byte { return p.dsaBytes }

// Fingerprint returns the 32-byte identity fingerprint.
func (p *PublicIdentity) Fingerprint() [FingerprintSize]byte { return p.fp }

// FingerprintHex returns the fingerprint as lowercase hex.
func (p *PublicIdentity) FingerprintHex() string { return hex.EncodeToString(p.fp[:]) }

// PeerID returns the first 8 bytes of the fingerprint.
func (p *PublicIdentity) PeerID() protocol.PeerID {
	var id protocol.PeerID
	copy(id[:], p.fp[:protocol.PeerIDSize])
	return id
}

// Equal reports whether two public identities are identical.
func (p *PublicIdentity) Equal(o *PublicIdentity) bool {
	return o != nil && subtle.ConstantTimeCompare(p.fp[:], o.fp[:]) == 1
}

// Verify verifies an ML-DSA-65 signature under the given context.
func (p *PublicIdentity) Verify(context string, msg, sig []byte) error {
	return mldsa.Verify(p.dsa, msg, sig, &mldsa.Options{Context: context})
}

// VerifyPacket verifies p.Signature over p.SigningBytes().
func (p *PublicIdentity) VerifyPacket(pkt *protocol.Packet) error {
	if len(pkt.Signature) == 0 {
		return errors.New("identity: packet is not signed")
	}
	msg, err := pkt.SigningBytes()
	if err != nil {
		return err
	}
	return p.Verify(ContextPacket, msg, pkt.Signature)
}

// Encapsulate generates a shared secret and ciphertext for this identity's
// static ML-KEM-768 key.
func (p *PublicIdentity) Encapsulate() (sharedKey, ciphertext []byte) {
	return p.kem.Encapsulate()
}
