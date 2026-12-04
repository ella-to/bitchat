package noise

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"ella.to/bitchat/identity"
)

// replayWindow is the number of out-of-order nonces accepted below the
// highest nonce seen. Mesh links may reorder packets (different relay paths).
const replayWindow = 1024

// NonceSize is the explicit nonce prefix of each transport message.
const NonceSize = 8

// Overhead is the per-message expansion of Session.Encrypt.
const Overhead = NonceSize + tagLen

// ErrReplay is returned for duplicated or too-old transport messages.
var ErrReplay = errors.New("noise: replayed or stale message")

// Session is an established bidirectional transport channel. Each message
// is [nonce u64 big-endian][ChaCha20-Poly1305 ciphertext]. Because the
// nonce is explicit, messages may arrive out of order; a sliding window
// rejects replays. Session is safe for concurrent use.
type Session struct {
	mu     sync.Mutex
	send   cipher.AEAD
	recv   cipher.AEAD
	sendN  uint64
	maxN   uint64 // highest received nonce + 1 (0 = none yet)
	window [replayWindow / 64]uint64
	hash   []byte
	remote *identity.PublicIdentity
}

func newSession(sendKey, recvKey, hash []byte, remote *identity.PublicIdentity) *Session {
	s, _ := chacha20poly1305.New(sendKey)
	r, _ := chacha20poly1305.New(recvKey)
	return &Session{send: s, recv: r, hash: append([]byte(nil), hash...), remote: remote}
}

// HandshakeHash returns the final handshake hash. Both sides compute the
// same value; it can be compared out of band to detect a MITM.
func (s *Session) HandshakeHash() []byte { return s.hash }

// Remote returns the authenticated identity of the peer.
func (s *Session) Remote() *identity.PublicIdentity { return s.remote }

func txNonce(n uint64) []byte {
	var b [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(b[4:], n)
	return b[:]
}

// Encrypt seals pt with associated data ad.
func (s *Session) Encrypt(ad, pt []byte) ([]byte, error) {
	s.mu.Lock()
	n := s.sendN
	if n == math.MaxUint64 {
		s.mu.Unlock()
		return nil, ErrNonceExhaust
	}
	s.sendN++
	s.mu.Unlock()

	out := make([]byte, NonceSize, NonceSize+len(pt)+tagLen)
	binary.BigEndian.PutUint64(out, n)
	return s.send.Seal(out, txNonce(n), pt, ad), nil
}

// Decrypt opens a message produced by the peer's Encrypt.
func (s *Session) Decrypt(ad, msg []byte) ([]byte, error) {
	if len(msg) < Overhead {
		return nil, ErrDecrypt
	}
	n := binary.BigEndian.Uint64(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkLocked(n) {
		return nil, ErrReplay
	}
	pt, err := s.recv.Open(nil, txNonce(n), msg[NonceSize:], ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	s.markLocked(n)
	return pt, nil
}

func (s *Session) checkLocked(n uint64) bool {
	if n == math.MaxUint64 {
		return false
	}
	if n >= s.maxN {
		return true
	}
	if s.maxN-n > replayWindow {
		return false
	}
	off := s.maxN - 1 - n
	return s.window[off/64]&(1<<(off%64)) == 0
}

func (s *Session) markLocked(n uint64) {
	if n >= s.maxN {
		shift := n + 1 - s.maxN
		s.shiftLocked(shift)
		s.maxN = n + 1
		s.window[0] |= 1
		return
	}
	off := s.maxN - 1 - n
	s.window[off/64] |= 1 << (off % 64)
}

// shiftLocked shifts the bitmap left by k bits (bit i = nonce maxN-1-i).
func (s *Session) shiftLocked(k uint64) {
	if k >= replayWindow {
		s.window = [replayWindow / 64]uint64{}
		return
	}
	words, bits := int(k/64), k%64
	w := s.window
	var out [replayWindow / 64]uint64
	for i := len(w) - 1; i >= 0; i-- {
		src := i - words
		if src < 0 {
			continue
		}
		v := w[src] << bits
		if bits != 0 && src-1 >= 0 {
			v |= w[src-1] >> (64 - bits)
		}
		out[i] = v
	}
	s.window = out
}
