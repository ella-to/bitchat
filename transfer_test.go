package bitchat

import (
	"bytes"
	crand "crypto/rand"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
)

// slowRadio is a link of so many bytes per second that can lose frames and
// be cut, with a queue that overflows like a real one.
type slowRadio struct {
	name string
	rate float64
	loss float64
	cut  atomic.Bool
	sent atomic.Int64 // bytes

	mu    sync.Mutex
	h     transport.Handler
	q     chan []byte
	other *slowRadio
	stop  chan struct{}
	once  sync.Once
}

func radioPair(rate, loss float64) (*slowRadio, *slowRadio) {
	mk := func() *slowRadio {
		return &slowRadio{name: "radio", rate: rate, loss: loss, q: make(chan []byte, 512), stop: make(chan struct{})}
	}
	a, b := mk(), mk()
	a.other, b.other = b, a
	return a, b
}

func (r *slowRadio) Name() string { return r.name }
func (r *slowRadio) handler() transport.Handler {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.h
}
func (r *slowRadio) Start(h transport.Handler) error {
	r.mu.Lock()
	r.h = h
	r.mu.Unlock()
	go func() {
		for {
			select {
			case <-r.stop:
				return
			case f := <-r.q:
				time.Sleep(time.Duration(float64(len(f)) / r.rate * float64(time.Second)))
				if o := r.other.handler(); o != nil && !r.cut.Load() && rand.Float64() >= r.loss {
					o.Frame(r.other, "peer", f)
				}
			}
		}
	}()
	h.LinkUp(r, "peer", transport.LinkInfo{})
	return nil
}
func (r *slowRadio) Send(_ transport.LinkID, f []byte) error {
	r.sent.Add(int64(len(f)))
	select {
	case r.q <- append([]byte(nil), f...):
		return nil
	default:
		return transport.ErrQueueFull
	}
}
func (r *slowRadio) Close() error { r.once.Do(func() { close(r.stop) }); return nil }

func radioNodes(t *testing.T, rate, loss float64) (a, b *testNode, ra, rb *slowRadio) {
	t.Helper()
	ra, rb = radioPair(rate, loss)
	nodes := newTestNodesWith(t, map[string]transport.Transport{"A": ra, "B": rb})
	a, b = nodes["A"], nodes["B"]
	waitPeer(t, a, b.ID())
	waitPeer(t, b, a.ID())
	return
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	crand.Read(b)
	return b
}

// receiveFile waits for the file, checking the progress on the way.
func receiveFile(t *testing.T, b *testNode, want []byte, d time.Duration) (steps int) {
	t.Helper()
	deadline := time.After(d)
	done := -1
	for {
		select {
		case ev := <-b.evs:
			switch e := ev.(type) {
			case TransferProgress:
				if !e.Incoming || e.Size != len(want) || e.Done < done {
					t.Fatalf("odd progress %+v after %d", e, done)
				}
				done = e.Done
				steps++
			case FileReceived:
				if !bytes.Equal(e.File.Content, want) || e.File.Name != "photo.jpg" || e.File.MIME != "image/jpeg" {
					t.Fatal("the file arrived changed")
				}
				return steps
			}
		case <-deadline:
			t.Fatalf("no file after %v (%d of %d bytes)", d, done, len(want))
		}
	}
}

// A file larger than the link's queue, over a slow radio: it arrives in
// little more than the time its bytes take, once, with progress; and a
// message written meanwhile does not wait for it.
func TestFileOverSlowRadio(t *testing.T) {
	const rate = 100_000
	a, b, ra, _ := radioNodes(t, rate, 0)
	file := randomBytes(400 << 10)
	a.Connect(b.ID())
	waitFor(t, a, 10*time.Second, func(SessionEstablished) bool { return true })
	before := ra.sent.Load()
	start := time.Now()
	id, err := a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	// Asking again is no second copy.
	if _, err := a.SendPrivateFileID(b.ID(), id, "photo.jpg", "image/jpeg", file); err != nil {
		t.Fatal(err)
	}
	asked := time.Now()
	a.SendPrivate(b.ID(), "are you getting it?")
	waitFor(t, a, 3*time.Second, func(d Delivered) bool { return d.MessageID != id })
	if d := time.Since(asked); d > 1500*time.Millisecond {
		t.Errorf("a message took %v behind the file", d)
	}
	steps := receiveFile(t, b, file, 30*time.Second)
	took := time.Since(start)
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })
	ideal := time.Duration(float64(len(file)) / rate * float64(time.Second))
	overhead := float64(ra.sent.Load()-before) / float64(len(file))
	t.Logf("%v (the bytes alone: %v), %d steps, %.2f bytes sent per byte", took.Round(time.Millisecond), ideal, steps, overhead)
	if took > ideal*3/2 || overhead > 1.25 || steps < 10 {
		t.Error("too slow, too much sent, or too little to see")
	}
	q, ok := a.Quality(b.ID())
	if !ok || q.Rate < rate/2 || q.Rate > rate*1.2 {
		t.Errorf("measured %.0f B/s on a radio of %d", q.Rate, rate)
	}
}

func TestFileOverLossyRadio(t *testing.T) {
	a, b, _, _ := radioNodes(t, 400_000, 0.03)
	file := randomBytes(200 << 10)
	a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	receiveFile(t, b, file, 60*time.Second)
	noEvent[FileReceived](t, b, time.Second)
}

// The radio goes away in the middle for longer than the peers believe in
// each other: the file goes on where it was.
func TestFileResumes(t *testing.T) {
	const rate = 100_000
	a, b, ra, rb := radioNodes(t, rate, 0)
	file := randomBytes(300 << 10)
	a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	waitFor(t, a, 20*time.Second, func(p TransferProgress) bool { return p.Done > len(file)/2 })
	ra.cut.Store(true)
	rb.cut.Store(true)
	waitFor(t, a, 20*time.Second, func(PeerLeft) bool { return true })
	before := ra.sent.Load()
	ra.cut.Store(false)
	rb.cut.Store(false)
	receiveFile(t, b, file, 30*time.Second)
	if again := ra.sent.Load() - before; again > int64(len(file))*3/4 {
		t.Errorf("sent %d bytes after the break: the whole file again?", again)
	}
}

// The receiver starts again in the middle and knows nothing: it gets the
// whole file.
func TestFileSurvivesReceiverForgetting(t *testing.T) {
	a, b, _, _ := radioNodes(t, 200_000, 0)
	file := randomBytes(300 << 10)
	a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	waitFor(t, a, 20*time.Second, func(p TransferProgress) bool { return p.Done > len(file)/2 })
	b.mu.Lock()
	clear(b.incoming)
	b.mu.Unlock()
	for len(b.evs) > 0 {
		<-b.evs
	}
	waitFor(t, b, 30*time.Second, func(f FileReceived) bool { return bytes.Equal(f.File.Content, file) })
}

// Once delivered, a file sent again is only confirmed again.
func TestFileIsDeliveredOnce(t *testing.T) {
	a, b, ra, _ := radioNodes(t, 1_000_000, 0)
	file := randomBytes(100 << 10)
	id, _ := a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	receiveFile(t, b, file, 20*time.Second)
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })
	before := ra.sent.Load()
	a.SendPrivateFileID(b.ID(), id, "photo.jpg", "image/jpeg", file)
	waitFor(t, a, 5*time.Second, func(d Delivered) bool { return d.MessageID == id })
	noEvent[FileReceived](t, b, 500*time.Millisecond)
	if again := ra.sent.Load() - before; again > 30<<10 {
		t.Errorf("%d bytes sent for a file that was there", again)
	}
}

// An older peer gets the file in one piece.
func TestFileToOlderPeer(t *testing.T) {
	a, b, _, _ := radioNodes(t, 4_000_000, 0)
	file := randomBytes(100 << 10)
	a.mu.Lock()
	a.peers[b.ID()].caps &^= protocol.CapTransfer
	a.mu.Unlock()
	a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	waitFor(t, b, 20*time.Second, func(f FileReceived) bool { return bytes.Equal(f.File.Content, file) })
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.outgoing) != 0 {
		t.Error("a transfer was started with a peer that does not know them")
	}
}

// A file takes the link that answers, not the fast one that only talks
// (and not both).
func TestFileAvoidsOneWayLink(t *testing.T) {
	a, b := oneWayPair(t)
	a.Connect(b.ID())
	waitFor(t, a, 10*time.Second, func(SessionEstablished) bool { return true })
	a.Probe(b.ID())
	q := waitFor(t, a, 5*time.Second, func(q QualityChanged) bool { return q.Quality.RTT > 0 })
	if q.Quality.Transport != "radio" {
		t.Fatalf("answered on %q", q.Quality.Transport)
	}
	file := randomBytes(100 << 10)
	a.SendPrivateFile(b.ID(), "photo.jpg", "image/jpeg", file)
	waitFor(t, b, 20*time.Second, func(f FileReceived) bool { return bytes.Equal(f.File.Content, file) })
}

// Probe measures the response time and estimates the rate without a file.
func TestProbe(t *testing.T) {
	const rate = 50_000
	a, b, _, _ := radioNodes(t, rate, 0)
	a.Connect(b.ID())
	waitFor(t, a, 10*time.Second, func(SessionEstablished) bool { return true })
	time.Sleep(300 * time.Millisecond)
	a.Probe(b.ID())
	q := waitFor(t, a, 10*time.Second, func(q QualityChanged) bool { return q.Quality.RTT > 0 && q.Quality.Rate > 0 })
	t.Logf("%v, %.0f B/s", q.Quality.RTT, q.Quality.Rate)
	if q.Quality.RTT > 500*time.Millisecond || q.Quality.Rate < rate/3 || q.Quality.Rate > rate*2 {
		t.Errorf("far from %d B/s", rate)
	}
}

// What a stranger offers is bounded.
func TestIncomingTransfersAreBounded(t *testing.T) {
	a, _ := soloNode(t, "A")
	offer := func(from byte, i int) {
		o := protocol.FileOffer{ID: string(rune('a' + i)), Size: protocol.MaxFileSize, PartSize: protocol.FilePartSize}
		b, err := o.Encode()
		if err != nil {
			t.Fatal(err)
		}
		a.handleFileOffer(PeerID{from}, b)
	}
	for i := range 20 {
		offer(1, i)
	}
	if n := len(a.incoming); n != maxIncomingPerPeer {
		t.Errorf("%d files from one peer", n)
	}
	for from := range 100 {
		offer(byte(from+1), 0)
	}
	total := 0
	for _, in := range a.incoming {
		total += in.offer.Size
	}
	if total > maxIncomingBytes {
		t.Errorf("%d bytes could arrive at once", total)
	}
}

// What a file is comes before it: the receiver knows its Meta from the
// first event on, and can look at what has arrived so far.
func TestFileMetaComesFirst(t *testing.T) {
	a, b, _, _ := radioNodes(t, 60_000, 0)
	data, meta := randomBytes(120_000), []byte("800x600 and a preview")
	err := a.SendPrivateFileOf(b.ID(), protocol.File{ID: "pic", Name: "a.jpg", MIME: "image/jpeg", Meta: meta, Content: data})
	if err != nil {
		t.Fatal(err)
	}
	looked := 0
	deadline := time.After(30 * time.Second)
	for {
		select {
		case ev := <-b.evs:
			switch e := ev.(type) {
			case TransferProgress:
				if string(e.Meta) != string(meta) {
					t.Fatalf("meta %q", e.Meta)
				}
				if f, ok := b.ArrivingFile(a.ID(), "pic"); ok {
					if len(f.Content) > 0 {
						looked++
					}
					if string(f.Meta) != string(meta) || !bytes.HasPrefix(data, f.Content) {
						t.Fatalf("what arrived (%d bytes) is not the beginning of the file", len(f.Content))
					}
				}
			case FileReceived:
				if string(e.File.Meta) != string(meta) || !bytes.Equal(e.File.Content, data) {
					t.Fatal("the file differs")
				}
				if looked < 2 {
					t.Fatalf("seen %d times while it came", looked)
				}
				if _, ok := b.ArrivingFile(a.ID(), "pic"); ok {
					t.Fatal("still arriving")
				}
				return
			}
		case <-deadline:
			t.Fatal("no file")
		}
	}
}
