package noise

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ella.to/bitchat/identity"
)

// replayWindow is the number of out-of-order nonces accepted below the
// highest nonce seen within one key epoch. Mesh links reorder packets.
const replayWindow = 1024

// NonceSize is the explicit nonce prefix of each transport message:
// epoch (u16) || counter (u48), big-endian.
const NonceSize = 8

// Overhead is the per-message expansion of Session.Encrypt.
const Overhead = NonceSize + tagLen

// Default rekey policy: each direction's key is replaced by
// HKDF(key, "bitchat-pq/v1/rekey") after RekeyInterval or RekeyMessages,
// whichever comes first. Old keys are erased, so a compromised key cannot
// decrypt earlier epochs (forward secrecy within a session).
const (
	DefaultRekeyInterval = 10 * time.Minute
	DefaultRekeyMessages = 1 << 16

	maxCounter   = 1<<48 - 1
	maxEpoch     = 1<<16 - 1
	maxEpochSkip = 16 // receiver fast-forwards at most this many epochs
)

// ErrReplay is returned for duplicated or too-old transport messages.
var ErrReplay = errors.New("noise: replayed or stale message")

// Session is an established bidirectional transport channel. It is safe
// for concurrent use.
type Session struct {
	mu      sync.Mutex
	send    sendState
	recv    *recvState // current epoch
	prev    *recvState // previous epoch, for stragglers
	hash    []byte
	remote  *identity.PublicIdentity
	created time.Time

	rekeyInterval time.Duration
	rekeyMessages uint64
	now           func() time.Time
}

type sendState struct {
	epoch   uint16
	counter uint64
	key     []byte
	aead    cipher.AEAD
	started time.Time
}

type recvState struct {
	epoch  uint16
	key    []byte
	aead   cipher.AEAD
	maxN   uint64 // highest counter + 1 (0 = none yet)
	window [replayWindow / 64]uint64
}

func newAEAD(k []byte) cipher.AEAD {
	a, err := chacha20poly1305.New(k)
	if err != nil {
		panic(err)
	}
	return a
}

func nextKey(k []byte) []byte {
	out, err := hkdf.Key(sha256.New, k, nil, "bitchat-pq/v1/rekey", keyLen)
	if err != nil {
		panic(err)
	}
	return out
}

func newSession(sendKey, recvKey, hash []byte, remote *identity.PublicIdentity) *Session {
	now := time.Now()
	sk := append([]byte(nil), sendKey...)
	rk := append([]byte(nil), recvKey...)
	return &Session{
		send:          sendState{key: sk, aead: newAEAD(sk), started: now},
		recv:          &recvState{key: rk, aead: newAEAD(rk)},
		hash:          append([]byte(nil), hash...),
		remote:        remote,
		created:       now,
		rekeyInterval: DefaultRekeyInterval,
		rekeyMessages: DefaultRekeyMessages,
		now:           time.Now,
	}
}

// SetRekeyPolicy overrides when the sending key is ratcheted. Zero values
// keep the defaults.
func (s *Session) SetRekeyPolicy(interval time.Duration, messages uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if interval > 0 {
		s.rekeyInterval = interval
	}
	if messages > 0 {
		s.rekeyMessages = min(messages, maxCounter)
	}
}

// HandshakeHash returns the final handshake hash. Both sides compute the
// same value; it can be compared out of band to detect a MITM.
func (s *Session) HandshakeHash() []byte { return s.hash }

// Remote returns the authenticated identity of the peer.
func (s *Session) Remote() *identity.PublicIdentity { return s.remote }

// Created returns when the session was established.
func (s *Session) Created() time.Time { return s.created }

// SendEpoch returns the current sending key epoch.
func (s *Session) SendEpoch() uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.send.epoch
}

func aeadNonce(counter uint64) []byte {
	var b [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(b[4:], counter)
	return b[:]
}

// Encrypt seals pt with associated data ad.
func (s *Session) Encrypt(ad, pt []byte) ([]byte, error) {
	s.mu.Lock()
	st := &s.send
	if st.counter >= s.rekeyMessages || s.now().Sub(st.started) >= s.rekeyInterval {
		if st.epoch == maxEpoch {
			s.mu.Unlock()
			return nil, ErrNonceExhaust
		}
		old := st.key
		st.key = nextKey(old)
		clear(old)
		st.aead = newAEAD(st.key)
		st.epoch++
		st.counter = 0
		st.started = s.now()
	}
	epoch, counter, aead := st.epoch, st.counter, st.aead
	st.counter++
	s.mu.Unlock()

	out := make([]byte, NonceSize, NonceSize+len(pt)+tagLen)
	binary.BigEndian.PutUint64(out, uint64(epoch)<<48|counter)
	return aead.Seal(out, aeadNonce(counter), pt, ad), nil
}

// Decrypt opens a message produced by the peer's Encrypt.
func (s *Session) Decrypt(ad, msg []byte) ([]byte, error) {
	if len(msg) < Overhead {
		return nil, ErrDecrypt
	}
	hdr := binary.BigEndian.Uint64(msg)
	epoch, counter := uint16(hdr>>48), hdr&maxCounter
	body := msg[NonceSize:]

	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case epoch == s.recv.epoch:
		return s.recv.open(counter, body, ad)
	case s.prev != nil && epoch == s.prev.epoch:
		return s.prev.open(counter, body, ad)
	case epoch > s.recv.epoch && int(epoch-s.recv.epoch) <= maxEpochSkip:
		// Fast-forward tentatively; commit only if the message authenticates.
		var states []*recvState
		k := s.recv.key
		for e := s.recv.epoch + 1; ; e++ {
			k = nextKey(k)
			states = append(states, &recvState{epoch: e, key: k, aead: newAEAD(k)})
			if e == epoch {
				break
			}
		}
		next := states[len(states)-1]
		pt, err := next.open(counter, body, ad)
		if err != nil {
			return nil, err
		}
		oldPrev, oldRecv := s.prev, s.recv
		if len(states) >= 2 {
			s.prev = states[len(states)-2]
			clear(oldRecv.key)
		} else {
			s.prev = oldRecv
		}
		if oldPrev != nil {
			clear(oldPrev.key)
		}
		s.recv = next
		return pt, nil
	default:
		return nil, ErrReplay
	}
}

func (r *recvState) open(counter uint64, body, ad []byte) ([]byte, error) {
	if !r.check(counter) {
		return nil, ErrReplay
	}
	pt, err := r.aead.Open(nil, aeadNonce(counter), body, ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	r.mark(counter)
	return pt, nil
}

func (r *recvState) check(n uint64) bool {
	if n >= r.maxN {
		return true
	}
	if r.maxN-n > replayWindow {
		return false
	}
	off := r.maxN - 1 - n
	return r.window[off/64]&(1<<(off%64)) == 0
}

func (r *recvState) mark(n uint64) {
	if n >= r.maxN {
		r.shift(n + 1 - r.maxN)
		r.maxN = n + 1
		r.window[0] |= 1
		return
	}
	off := r.maxN - 1 - n
	r.window[off/64] |= 1 << (off % 64)
}

// shift shifts the bitmap left by k bits (bit i = counter maxN-1-i).
func (r *recvState) shift(k uint64) {
	if k >= replayWindow {
		r.window = [replayWindow / 64]uint64{}
		return
	}
	words, bits := int(k/64), k%64
	w := r.window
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
	r.window = out
}
