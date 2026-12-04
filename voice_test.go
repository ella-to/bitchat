package bitchat

import (
	"bytes"
	"fmt"
	"sort"
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport/memory"
)

func TestPublicVoiceBurst(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B")
	a, b := nodes["A"], nodes["B"]
	net.Connect("A", "B")
	waitPeer(t, b, a.ID())

	vs := a.StartVoice(nil, protocol.CodecOpus)
	var sent [][]byte
	for i := range 23 { // 23 x 20ms frames -> 5 packets incl. final
		f := []byte(fmt.Sprintf("opus-frame-%02d", i))
		sent = append(sent, f)
		vs.Write(f)
	}
	vs.Close()

	type pkt struct {
		seq    uint16
		frames [][]byte
	}
	var got []pkt
	end := waitFor(t, b, 5*time.Second, func(e VoiceEnd) bool { return e.BurstID == vs.ID() })
	for _, ev := range b.backlog {
		if f, ok := ev.(VoiceFrame); ok && f.BurstID == vs.ID() {
			got = append(got, pkt{f.Seq, f.Frames})
		}
	}
	if !end.Verified || end.Private || end.Packets != 5 {
		t.Fatalf("bad end: %+v", end)
	}
	sort.Slice(got, func(i, j int) bool { return got[i].seq < got[j].seq })
	var frames [][]byte
	for _, p := range got {
		frames = append(frames, p.frames...)
	}
	if len(frames) != len(sent) {
		t.Fatalf("got %d frames want %d", len(frames), len(sent))
	}
	for i := range sent {
		if !bytes.Equal(frames[i], sent[i]) {
			t.Fatalf("frame %d mismatch", i)
		}
	}
}

func TestPrivateVoiceAndTTL(t *testing.T) {
	net := memory.NewNetwork()
	nodes := newTestNodes(t, net, "A", "B", "C", "D", "E")
	a := nodes["A"]
	for _, pair := range [][2]string{{"A", "B"}, {"B", "C"}, {"C", "D"}, {"D", "E"}} {
		net.Connect(pair[0], pair[1])
	}
	waitPeer(t, a, nodes["E"].ID())
	waitPeer(t, nodes["E"], a.ID())

	// Public voice reaches 3 hops (D) but not 4 (E).
	vs := a.StartVoice(nil, protocol.CodecOpus)
	vs.Write([]byte("x"))
	vs.Close()
	waitFor(t, nodes["D"], 5*time.Second, func(e VoiceEnd) bool { return e.BurstID == vs.ID() })
	noEvent[VoiceEnd](t, nodes["E"], 500*time.Millisecond)

	// Private voice to E goes end to end (encrypted, any distance).
	e := nodes["E"].ID()
	pv := a.StartVoice(&e, protocol.CodecOpus)
	pv.Write([]byte("secret audio"))
	pv.Close()
	f := waitFor(t, nodes["E"], 10*time.Second, func(f VoiceFrame) bool { return f.BurstID == pv.ID() })
	if !f.Private || string(f.Frames[0]) != "secret audio" {
		t.Fatalf("bad private frame %+v", f)
	}
	end := waitFor(t, nodes["E"], 10*time.Second, func(e VoiceEnd) bool { return e.BurstID == pv.ID() })
	if !end.Verified || !end.Private {
		t.Fatalf("bad private end %+v", end)
	}
}
