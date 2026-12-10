package noise

import (
	"crypto/mlkem"
	"errors"
	"fmt"

	"ella.to/bitchat/identity"
)

// Sizes of the fixed-size handshake fields.
const (
	ekSize   = mlkem.EncapsulationKeySize768 // 1184
	ctSize   = mlkem.CiphertextSize768       // 1088
	dsaPKLen = identity.SigningKeySize       // 1952
	sigLen   = identity.SignatureSize        // 3309
	authLen  = dsaPKLen + sigLen
)

// Message sizes without application payload (payload adds len + 16 bytes,
// except in message 1 where it is sent in the clear).
const (
	// EphemeralKeySize is the size of the ephemeral key that starts message 1.
	EphemeralKeySize = ekSize

	Msg1Size = ekSize
	Msg2Size = ctSize + ekSize + tagLen + authLen + tagLen
	Msg3Size = ctSize + tagLen + ekSize + tagLen + authLen + tagLen
	Msg4Size = ctSize + tagLen
)

// Errors returned by the handshake.
var (
	ErrOutOfOrder  = errors.New("noise: handshake message out of order")
	ErrShort       = errors.New("noise: handshake message too short")
	ErrAuth        = errors.New("noise: peer identity signature invalid")
	ErrNotComplete = errors.New("noise: handshake not complete")
)

// Handshake runs one side of the pqXX handshake.
//
// Message flow (I = initiator, R = responder):
//
//  1. I -> R: e
//  2. R -> I: ekem, s, sig_R(h)
//  3. I -> R: skem, s, sig_I(h)
//  4. R -> I: skem
//
// "ekem" encapsulates to the peer's ephemeral key, "skem" to the peer's
// static key. sig is an ML-DSA-65 signature over the handshake hash h at
// that point, binding the peer's signing identity to this exact session.
// After message 4 both sides call Session.
type Handshake struct {
	initiator bool
	local     *identity.Identity
	ss        *symmetricState
	step      int // number of messages processed so far (0..4)

	e  *mlkem.DecapsulationKey768 // initiator ephemeral
	re *mlkem.EncapsulationKey768 // responder: remote ephemeral
	rs []byte                     // remote static KEM key
	rp *identity.PublicIdentity   // remote identity (after auth)
}

// NewInitiator starts a handshake as initiator. prologue must match on both
// sides (it is mixed into the transcript but never sent).
func NewInitiator(local *identity.Identity, prologue []byte) *Handshake {
	return &Handshake{initiator: true, local: local, ss: newSymmetricState(prologue)}
}

// NewResponder starts a handshake as responder.
func NewResponder(local *identity.Identity, prologue []byte) *Handshake {
	return &Handshake{initiator: false, local: local, ss: newSymmetricState(prologue)}
}

// Initiator reports the role of this side.
func (h *Handshake) Initiator() bool { return h.initiator }

// NextStep returns the number (1..4) of the next message to be written or
// read, or 5 when complete.
func (h *Handshake) NextStep() int { return h.step + 1 }

// Complete reports whether all four messages have been processed.
func (h *Handshake) Complete() bool { return h.step == 4 }

// WritesNext reports whether this side must write the next message.
func (h *Handshake) WritesNext() bool {
	if h.Complete() {
		return false
	}
	// Initiator writes messages 1 and 3; responder writes 2 and 4.
	return (h.step%2 == 0) == h.initiator
}

// RemoteIdentity returns the authenticated remote identity, available once
// the peer's signature has been verified (after reading message 2 as
// initiator or message 3 as responder).
func (h *Handshake) RemoteIdentity() *identity.PublicIdentity { return h.rp }

// Hash returns the current handshake hash (channel binding value once the
// handshake is complete).
func (h *Handshake) Hash() []byte { return append([]byte(nil), h.ss.h[:]...) }

func (h *Handshake) signTranscript() ([]byte, error) {
	role := byte('R')
	if h.initiator {
		role = 'I'
	}
	sig, err := h.local.Sign(identity.ContextHandshake, append([]byte{role}, h.ss.h[:]...))
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), h.local.Public().SigningKey()...), sig...), nil
}

func (h *Handshake) verifyTranscript(transcript []byte, auth []byte) error {
	if len(auth) != authLen {
		return ErrShort
	}
	pub, err := identity.NewPublicIdentity(h.rs, auth[:dsaPKLen])
	if err != nil {
		return fmt.Errorf("noise: %w", err)
	}
	role := byte('I')
	if h.initiator {
		role = 'R'
	}
	if err := pub.Verify(identity.ContextHandshake, append([]byte{role}, transcript...), auth[dsaPKLen:]); err != nil {
		return ErrAuth
	}
	h.rp = pub
	return nil
}

// EphemeralKey returns the initiator's ephemeral ML-KEM encapsulation key
// for this handshake, generating it if necessary. It is the first
// EphemeralKeySize bytes of message 1, so a caller can put something bound
// to this exact handshake (e.g. a MAC over the key) into message 1's
// payload before calling WriteMessage.
func (h *Handshake) EphemeralKey() ([]byte, error) {
	if !h.initiator || h.step != 0 {
		return nil, ErrOutOfOrder
	}
	if h.e == nil {
		e, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		h.e = e
	}
	return h.e.EncapsulationKey().Bytes(), nil
}

// WriteMessage produces the next handshake message carrying payload.
// Payload in message 1 is sent unencrypted; later payloads are encrypted.
func (h *Handshake) WriteMessage(payload []byte) ([]byte, error) {
	if !h.WritesNext() {
		return nil, ErrOutOfOrder
	}
	var out []byte
	switch h.step {
	case 0: // -> e
		ek, err := h.EphemeralKey()
		if err != nil {
			return nil, err
		}
		h.ss.mixHash(ek)
		out = append(out, ek...)

	case 1: // <- ekem, s, sig
		ss, ct := h.re.Encapsulate()
		out = append(out, ct...)
		h.ss.mixHash(ct)
		h.ss.mixKey(ss)
		encS, err := h.ss.encryptAndHash(h.local.Public().KEMKey())
		if err != nil {
			return nil, err
		}
		out = append(out, encS...)
		auth, err := h.signTranscript()
		if err != nil {
			return nil, err
		}
		encAuth, err := h.ss.encryptAndHash(auth)
		if err != nil {
			return nil, err
		}
		out = append(out, encAuth...)

	case 2: // -> skem, s, sig
		rs, err := mlkem.NewEncapsulationKey768(h.rs)
		if err != nil {
			return nil, err
		}
		ss, ct := rs.Encapsulate()
		encCT, err := h.ss.encryptAndHash(ct)
		if err != nil {
			return nil, err
		}
		out = append(out, encCT...)
		h.ss.mixKey(ss)
		encS, err := h.ss.encryptAndHash(h.local.Public().KEMKey())
		if err != nil {
			return nil, err
		}
		out = append(out, encS...)
		auth, err := h.signTranscript()
		if err != nil {
			return nil, err
		}
		encAuth, err := h.ss.encryptAndHash(auth)
		if err != nil {
			return nil, err
		}
		out = append(out, encAuth...)

	case 3: // <- skem
		rs, err := mlkem.NewEncapsulationKey768(h.rs)
		if err != nil {
			return nil, err
		}
		ss, ct := rs.Encapsulate()
		encCT, err := h.ss.encryptAndHash(ct)
		if err != nil {
			return nil, err
		}
		out = append(out, encCT...)
		h.ss.mixKey(ss)
	}

	encP, err := h.ss.encryptAndHash(payload)
	if err != nil {
		return nil, err
	}
	out = append(out, encP...)
	h.step++
	return out, nil
}

// ReadMessage consumes the next handshake message and returns its payload.
// On error the handshake must be discarded.
func (h *Handshake) ReadMessage(msg []byte) ([]byte, error) {
	if h.Complete() || h.WritesNext() {
		return nil, ErrOutOfOrder
	}
	take := func(n int) ([]byte, error) {
		if len(msg) < n {
			return nil, ErrShort
		}
		b := msg[:n]
		msg = msg[n:]
		return b, nil
	}

	switch h.step {
	case 0: // responder reads e
		ek, err := take(ekSize)
		if err != nil {
			return nil, err
		}
		re, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return nil, fmt.Errorf("noise: bad ephemeral: %w", err)
		}
		h.re = re
		h.ss.mixHash(ek)

	case 1: // initiator reads ekem, s, sig
		ct, err := take(ctSize)
		if err != nil {
			return nil, err
		}
		h.ss.mixHash(ct)
		ss, err := h.e.Decapsulate(ct)
		if err != nil {
			return nil, err
		}
		h.ss.mixKey(ss)
		encS, err := take(ekSize + tagLen)
		if err != nil {
			return nil, err
		}
		rs, err := h.ss.decryptAndHash(encS)
		if err != nil {
			return nil, err
		}
		h.rs = rs
		transcript := h.ss.h
		encAuth, err := take(authLen + tagLen)
		if err != nil {
			return nil, err
		}
		auth, err := h.ss.decryptAndHash(encAuth)
		if err != nil {
			return nil, err
		}
		if err := h.verifyTranscript(transcript[:], auth); err != nil {
			return nil, err
		}

	case 2: // responder reads skem, s, sig
		encCT, err := take(ctSize + tagLen)
		if err != nil {
			return nil, err
		}
		ct, err := h.ss.decryptAndHash(encCT)
		if err != nil {
			return nil, err
		}
		ss, err := h.local.Decapsulate(ct)
		if err != nil {
			return nil, err
		}
		h.ss.mixKey(ss)
		encS, err := take(ekSize + tagLen)
		if err != nil {
			return nil, err
		}
		rs, err := h.ss.decryptAndHash(encS)
		if err != nil {
			return nil, err
		}
		h.rs = rs
		transcript := h.ss.h
		encAuth, err := take(authLen + tagLen)
		if err != nil {
			return nil, err
		}
		auth, err := h.ss.decryptAndHash(encAuth)
		if err != nil {
			return nil, err
		}
		if err := h.verifyTranscript(transcript[:], auth); err != nil {
			return nil, err
		}

	case 3: // initiator reads skem
		encCT, err := take(ctSize + tagLen)
		if err != nil {
			return nil, err
		}
		ct, err := h.ss.decryptAndHash(encCT)
		if err != nil {
			return nil, err
		}
		ss, err := h.local.Decapsulate(ct)
		if err != nil {
			return nil, err
		}
		h.ss.mixKey(ss)
	}

	payload, err := h.ss.decryptAndHash(msg)
	if err != nil {
		return nil, err
	}
	h.step++
	if h.initiator && h.step == 2 {
		h.e = nil // the ephemeral is not needed after message 2
	}
	return payload, nil
}

// Session returns the transport session. It may only be called once the
// handshake is complete.
func (h *Handshake) Session() (*Session, error) {
	if !h.Complete() {
		return nil, ErrNotComplete
	}
	k1, k2 := h.ss.split()
	send, recv := k1, k2
	if !h.initiator {
		send, recv = k2, k1
	}
	s := newSession(send[:], recv[:], h.ss.h[:], h.rp)
	// Wipe handshake secrets.
	h.ss.ck = [hashLen]byte{}
	h.re = nil
	return s, nil
}
