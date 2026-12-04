package ble

import (
	"bytes"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"ella.to/bitchat/transport"
)

func TestChunkRoundTrip(t *testing.T) {
	for _, mtu := range []int{MinMTU, 23, 100, 182, 512} {
		for _, size := range []int{0, 1, 10, 11, 12, 200, 513, 4000} {
			frame := make([]byte, size)
			rand.Read(frame)
			a := newAssembler()
			var got []byte
			chunks := splitFrame(frame, mtu)
			for i, c := range chunks {
				if len(c) > mtu {
					t.Fatalf("mtu %d: chunk %d is %d bytes", mtu, i, len(c))
				}
				if f := a.add(c, time.Now()); f != nil {
					if i != len(chunks)-1 {
						t.Fatal("completed early")
					}
					got = f
				}
			}
			if got == nil || !bytes.Equal(got, frame) {
				t.Fatalf("mtu %d size %d: mismatch", mtu, size)
			}
		}
	}
}

func TestChunkInterleavedSenders(t *testing.T) {
	f1 := bytes.Repeat([]byte{1}, 500)
	f2 := bytes.Repeat([]byte{2}, 700)
	c1, c2 := splitFrame(f1, 40), splitFrame(f2, 40)
	a := newAssembler()
	var done [][]byte
	for i := 0; i < len(c1) || i < len(c2); i++ {
		if i < len(c1) {
			if f := a.add(c1[i], time.Now()); f != nil {
				done = append(done, f)
			}
		}
		if i < len(c2) {
			if f := a.add(c2[i], time.Now()); f != nil {
				done = append(done, f)
			}
		}
	}
	if len(done) != 2 || !bytes.Equal(done[0], f1) || !bytes.Equal(done[1], f2) {
		t.Fatalf("interleaved reassembly failed: %d frames", len(done))
	}
}

func TestChunkGarbageAndMissingFirst(t *testing.T) {
	a := newAssembler()
	c := splitFrame(bytes.Repeat([]byte{3}, 100), 30)
	for _, x := range c[1:] { // first chunk lost
		if a.add(x, time.Now()) != nil {
			t.Fatal("frame without first chunk completed")
		}
	}
	if a.add([]byte("garbage!!"), time.Now()) != nil {
		t.Fatal("garbage accepted")
	}
	// A subsequent good frame still works.
	frame := []byte("hello")
	var got []byte
	for _, x := range splitFrame(frame, 30) {
		if f := a.add(x, time.Now()); f != nil {
			got = f
		}
	}
	if !bytes.Equal(got, frame) {
		t.Fatal("recovery failed")
	}
}

// fakeDriver is a fake radio; connectFake links two of them.
type fakeDriver struct {
	mu    sync.Mutex
	ev    DriverEvents
	peers map[string]fakePeer // link -> remote
	mtu   int
	ready chan struct{}
}

type fakePeer struct {
	d    *fakeDriver
	link string // link id on the remote side
}

func newFakeDriver(mtu int) *fakeDriver {
	return &fakeDriver{peers: map[string]fakePeer{}, mtu: mtu, ready: make(chan struct{})}
}

func (d *fakeDriver) Start(_ DriverConfig, ev DriverEvents) error {
	d.ev = ev
	close(d.ready)
	return nil
}

func (d *fakeDriver) Write(link string, chunk []byte) error {
	if len(chunk) > d.mtu {
		panic("chunk exceeds mtu")
	}
	d.mu.Lock()
	p, ok := d.peers[link]
	d.mu.Unlock()
	if !ok {
		return transport.ErrUnknownLink
	}
	p.d.ev.Data(p.link, append([]byte(nil), chunk...))
	return nil
}

func (d *fakeDriver) Stop() error { return nil }

func connectFake(a, b *fakeDriver, la, lb string) {
	<-a.ready
	<-b.ready
	a.mu.Lock()
	a.peers[la] = fakePeer{b, lb}
	a.mu.Unlock()
	b.mu.Lock()
	b.peers[lb] = fakePeer{a, la}
	b.mu.Unlock()
	a.ev.LinkUp(la, a.mtu, false)
	b.ev.LinkUp(lb, b.mtu, false)
}

type collect struct {
	mu     sync.Mutex
	frames [][]byte
	ups    int
}

func (c *collect) LinkUp(transport.Transport, transport.LinkID, transport.LinkInfo) {
	c.mu.Lock()
	c.ups++
	c.mu.Unlock()
}
func (c *collect) LinkDown(transport.Transport, transport.LinkID) {}
func (c *collect) Frame(_ transport.Transport, _ transport.LinkID, f []byte) {
	c.mu.Lock()
	c.frames = append(c.frames, f)
	c.mu.Unlock()
}

func TestTransportOverFakeDriver(t *testing.T) {
	da, db := newFakeDriver(23), newFakeDriver(23)
	ta, _ := New(Config{Driver: da})
	tb, _ := New(Config{Driver: db})
	ca, cb := &collect{}, &collect{}
	ta.Start(ca)
	tb.Start(cb)
	connectFake(da, db, "toB", "toA")

	var sent [][]byte
	for i := range 50 {
		f := make([]byte, 50+i*37)
		rand.Read(f)
		sent = append(sent, f)
		if err := ta.Send("toB", f); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cb.mu.Lock()
		n := len(cb.frames)
		cb.mu.Unlock()
		if n == len(sent) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if len(cb.frames) != len(sent) {
		t.Fatalf("got %d frames want %d", len(cb.frames), len(sent))
	}
	for i := range sent {
		if !bytes.Equal(sent[i], cb.frames[i]) {
			t.Fatalf("frame %d mismatch", i)
		}
	}
	ta.Close()
	tb.Close()
}
