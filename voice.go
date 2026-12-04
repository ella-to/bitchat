package bitchat

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"ella.to/bitchat/protocol"
)

// Push-to-talk voice.
//
//	vs := node.StartVoice(nil, protocol.CodecOpus) // nil = public, or &peerID
//	for frame := range encoder { vs.Write(frame) }  // e.g. 20 ms Opus frames
//	vs.Close()                                      // final, signed packet
//
// Frames are batched into packets (VoicePacketFrames frames, ~100 ms) to
// amortise headers. Receivers get VoiceFrame events as packets arrive and a
// VoiceEnd event with the verification result when the burst completes.

const (
	voiceFramesPerPacket = 5
	voiceMaxPacketBytes  = 400
	voiceBurstLifetime   = 2 * time.Minute
)

// VoiceStream sends one push-to-talk burst. It is safe for concurrent use.
type VoiceStream struct {
	n      *Node
	to     *PeerID
	mu     sync.Mutex
	burst  [8]byte
	codec  uint8
	seq    uint16
	buf    [][]byte
	size   int
	digest [32]byte
	closed bool
}

// StartVoice begins a burst to a peer (encrypted) or, with to == nil, to
// everyone nearby (public, limited to Config.VoiceTTL hops).
func (n *Node) StartVoice(to *PeerID, codec uint8) *VoiceStream {
	v := &VoiceStream{n: n, codec: codec}
	if to != nil {
		id := *to
		v.to = &id
	}
	rand.Read(v.burst[:])
	return v
}

// ID returns the burst ID (hex), matching VoiceFrame.BurstID on receivers.
func (v *VoiceStream) ID() string { return hex.EncodeToString(v.burst[:]) }

// Write queues one encoded audio frame.
func (v *VoiceStream) Write(frame []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return errors.New("bitchat: voice stream closed")
	}
	v.buf = append(v.buf, append([]byte(nil), frame...))
	v.size += len(frame)
	if len(v.buf) >= voiceFramesPerPacket || v.size >= voiceMaxPacketBytes {
		return v.flushLocked(false)
	}
	return nil
}

// Flush sends buffered frames now.
func (v *VoiceStream) Flush() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || len(v.buf) == 0 {
		return nil
	}
	return v.flushLocked(false)
}

// Close sends the final packet.
func (v *VoiceStream) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil
	}
	err := v.flushLocked(true)
	v.closed = true
	return err
}

func (v *VoiceStream) flushLocked(final bool) error {
	p := protocol.VoicePacket{Burst: v.burst, Seq: v.seq, Codec: v.codec, Frames: v.buf}
	if final {
		p.Flags |= protocol.VoiceFinal
		p.Digest = v.digest
	}
	body, err := p.Encode()
	if err != nil {
		return err
	}
	if !final {
		v.digest = protocol.VoiceDigest(v.digest, body)
	}
	v.seq++
	v.buf, v.size = nil, 0

	n := v.n
	if v.to != nil {
		return n.sendEncrypted(*v.to, protocol.NoiseVoiceFrame, body, "")
	}
	// Only the final packet of a public burst is signed (it commits to the
	// whole burst through the digest chain).
	pkt, err := n.newPacket(protocol.TypeVoiceFrame, nil, body, final && !n.cfg.DisableMessageSigning)
	if err != nil {
		return err
	}
	pkt.TTL = n.cfg.VoiceTTL // TTL is not covered by the signature
	return n.sendOwn(pkt)
}

// burstState tracks a burst being received.
type burstState struct {
	bodies  map[uint16][]byte
	created time.Time
}

type burstKey struct {
	from  PeerID
	burst [8]byte
}

func (n *Node) handleVoice(from PeerID, nick string, body []byte, pkt *protocol.Packet, private bool) {
	v, err := protocol.DecodeVoicePacket(body)
	if err != nil {
		return
	}
	id := hex.EncodeToString(v.Burst[:])
	n.events.push(VoiceFrame{BurstID: id, From: from, Nickname: nick, Seq: v.Seq, Codec: v.Codec, Frames: v.Frames, Private: private})

	k := burstKey{from, v.Burst}
	n.mu.Lock()
	now := time.Now()
	for bk, b := range n.bursts {
		if now.Sub(b.created) > voiceBurstLifetime {
			delete(n.bursts, bk)
		}
	}
	b := n.bursts[k]
	if b == nil {
		if len(n.bursts) >= 64 {
			n.mu.Unlock()
			return
		}
		b = &burstState{bodies: map[uint16][]byte{}, created: now}
		n.bursts[k] = b
	}
	if !v.Final() {
		if len(b.bodies) < 4096 {
			b.bodies[v.Seq] = body
		}
		n.mu.Unlock()
		return
	}
	delete(n.bursts, k)
	n.mu.Unlock()

	verified := private // session traffic is authenticated
	if !private && pkt != nil && len(pkt.Signature) > 0 {
		var d [32]byte
		complete := true
		for s := uint16(0); s < v.Seq; s++ {
			bd, ok := b.bodies[s]
			if !ok {
				complete = false
				break
			}
			d = protocol.VoiceDigest(d, bd)
		}
		if complete && d == v.Digest {
			_, sigOK, _ := n.verifiedSender(pkt)
			verified = sigOK
		}
	}
	n.events.push(VoiceEnd{BurstID: id, From: from, Nickname: nick, Private: private, Verified: verified, Packets: int(v.Seq) + 1})
}

func (n *Node) handlePublicVoice(pkt *protocol.Packet) {
	n.mu.Lock()
	from := n.resolveLocked(pkt.Sender)
	nick := ""
	if p := n.peers[from]; p != nil {
		nick = p.nickname
	}
	n.mu.Unlock()
	n.handleVoice(from, nick, pkt.Payload, pkt, false)
}
