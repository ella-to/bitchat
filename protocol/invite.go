package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
)

// Handshake proofs and invites (privacy mode).
//
// A privacy-mode node only answers a handshake from someone who proves, in
// the first message, to be one of its contacts. Otherwise anybody could
// start a handshake with a rotating address and read the node's identity
// from the reply. The proof is the payload of handshake message 1:
//
//	0x01 || HMAC-SHA256(secret, "bitchat-pq/v1/hs-proof" ||
//	                    ephemeralKey || initiatorAddr || responderAddr)[0:16]
//
// secret is the recognition secret the responder gave this contact (or an
// invite's secret). Covering the initiator's ephemeral ML-KEM key ties the
// proof to one handshake: copied onto another ephemeral key it is invalid,
// and replayed as is, the reply is encrypted to a key only the real contact
// holds.

// HandshakeProofSize is the size of the message-1 payload carrying a proof.
const HandshakeProofSize = 1 + 16

const handshakeProofV1 = 0x01

// HandshakeProof builds the message-1 payload proving knowledge of secret.
func HandshakeProof(secret, ephemeralKey []byte, initiator, responder PeerID) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("bitchat-pq/v1/hs-proof"))
	m.Write(ephemeralKey)
	m.Write(initiator[:])
	m.Write(responder[:])
	return append([]byte{handshakeProofV1}, m.Sum(nil)[:16]...)
}

// CheckHandshakeProof reports whether payload is a valid proof for secret.
func CheckHandshakeProof(payload, secret, ephemeralKey []byte, initiator, responder PeerID) bool {
	if len(payload) != HandshakeProofSize || payload[0] != handshakeProofV1 {
		return false
	}
	return hmac.Equal(payload, HandshakeProof(secret, ephemeralKey, initiator, responder))
}

// InviteSize is the size of an encoded invite: small enough for a QR code.
const InviteSize = 1 + 32 + 32

const inviteV1 = 0x01

// Invite lets two people who never met become contacts without either
// node answering strangers. The inviter shows it out of band (QR code,
// link); it holds a one-time secret and the inviter's full fingerprint:
//
//	0x01 || secret [32] || fingerprint [32]
//
// The secret lets the invitee recognise the inviter's rotating address and
// prove itself in the handshake; the fingerprint pins the inviter's keys.
type Invite struct {
	Secret      []byte // 32 bytes
	Fingerprint [32]byte
}

// Encode encodes the invite.
func (i *Invite) Encode() ([]byte, error) {
	if len(i.Secret) != 32 {
		return nil, ErrMalformed
	}
	b := make([]byte, 0, InviteSize)
	b = append(b, inviteV1)
	b = append(b, i.Secret...)
	return append(b, i.Fingerprint[:]...), nil
}

// DecodeInvite parses an invite.
func DecodeInvite(b []byte) (*Invite, error) {
	if len(b) != InviteSize || b[0] != inviteV1 {
		return nil, ErrMalformed
	}
	i := &Invite{Secret: append([]byte(nil), b[1:33]...)}
	copy(i.Fingerprint[:], b[33:])
	return i, nil
}

// PeerID returns the inviter's peer ID.
func (i *Invite) PeerID() PeerID {
	var id PeerID
	copy(id[:], i.Fingerprint[:PeerIDSize])
	return id
}
