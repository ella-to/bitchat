// Command bitchat-bench measures how fast bitchat-pq moves small, frequent
// messages (multiplayer game state) and how many devices it can serve.
//
//	go run ./cmd/bitchat-bench            # everything (a few minutes)
//	go run ./cmd/bitchat-bench -quick     # smaller matrix
//
// It reports three things:
//
//  1. CPU cost of each protocol operation (real code, this machine).
//  2. Bytes on air per game update for each API (real encoder, padding and
//     BLE chunking).
//  3. Game simulations: real Nodes and the real BLE transport (chunking,
//     queues, reassembly) over a simulated radio. The radio model shares each
//     device's airtime across all its connections, adds connection-interval
//     latency and applies back-pressure. Its throughput profiles are
//     estimates of typical phones; calibrate them against real hardware.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/noise"
	"ella.to/bitchat/protocol"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
)

// ---------------------------------------------------------------------------
// Radio model

// profile is an estimated BLE link class. Rate is application-level
// throughput (bytes/s) of one device's radio, shared by all its connections
// and by sending and receiving (the radio is half-duplex).
type profile struct {
	name string
	rate float64       // bytes/s of airtime per device
	ci   time.Duration // connection interval
	mtu  int           // max bytes per write/notification (ATT MTU - 3)
	note string
}

var profiles = []profile{
	{"slow", 10_000, 30 * time.Millisecond, 182, "older phones, 1M PHY, 30 ms interval"},
	{"typical", 40_000, 15 * time.Millisecond, 244, "modern phones, 1M PHY + data length extension"},
	{"fast", 120_000, 7500 * time.Microsecond, 509, "BLE 5 2M PHY, 7.5 ms interval, both ends support it"},
}

const perWriteOverhead = 7 // L2CAP + ATT header bytes per write

type air struct {
	mu      sync.Mutex
	prof    profile
	pending atomic.Int64 // chunks queued for delivery
	devs    []*device
}

// idle reports whether no radio is busy and nothing is in flight.
func (a *air) idle() bool {
	if a.pending.Load() > 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for _, d := range a.devs {
		if d.free.After(now) {
			return false
		}
	}
	return true
}

// waitIdle waits until the radio has been idle for a while.
func (a *air) waitIdle(limit time.Duration) time.Duration {
	start := time.Now()
	quiet := 0
	for time.Since(start) < limit {
		if a.idle() {
			if quiet++; quiet >= 10 {
				break
			}
		} else {
			quiet = 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	return time.Since(start)
}

type device struct {
	air     *air
	name    string
	mu      sync.Mutex
	free    time.Time // when this radio is next idle
	ev      ble.DriverEvents
	links   map[string]*simLink
	started chan struct{}
	bytes   atomic.Int64 // bytes transmitted
}

type simLink struct {
	to     *device
	remote string // link name on the receiving side
	lastAt time.Time
	q      chan delivery
}

type delivery struct {
	at    time.Time
	chunk []byte
}

func newDevice(a *air, name string) *device {
	d := &device{air: a, name: name, links: map[string]*simLink{}, started: make(chan struct{})}
	a.mu.Lock()
	a.devs = append(a.devs, d)
	a.mu.Unlock()
	return d
}

func (d *device) Start(_ ble.DriverConfig, ev ble.DriverEvents) error {
	d.ev = ev
	close(d.started)
	return nil
}

func (d *device) Stop() error { return nil }

// Write models one GATT write: it waits for airtime on both radios (the
// sender's and the receiver's), then delivers after the next connection
// event.
func (d *device) Write(link string, chunk []byte) error {
	d.mu.Lock()
	l := d.links[link]
	d.mu.Unlock()
	if l == nil {
		return transport.ErrUnknownLink
	}
	p := d.air.prof
	dur := time.Duration(float64(len(chunk)+perWriteOverhead) / p.rate * float64(time.Second))

	d.air.mu.Lock()
	now := time.Now()
	start := now
	if d.free.After(start) {
		start = d.free
	}
	if l.to.free.After(start) {
		start = l.to.free
	}
	end := start.Add(dur)
	d.free, l.to.free = end, end
	at := end.Add(time.Duration(mrand.Int64N(int64(p.ci))))
	if at.Before(l.lastAt) {
		at = l.lastAt
	}
	l.lastAt = at
	d.air.mu.Unlock()

	d.bytes.Add(int64(len(chunk) + perWriteOverhead))
	if w := time.Until(start); w > 0 {
		time.Sleep(w) // back-pressure: the stack cannot outrun the radio
	}
	d.air.pending.Add(1)
	l.q <- delivery{at, append([]byte(nil), chunk...)}
	return nil
}

func pair(a, b *device) {
	<-a.started
	<-b.started
	mk := func(from, to *device) *simLink {
		l := &simLink{to: to, remote: "to-" + from.name, q: make(chan delivery, 1<<16)}
		go func() {
			for dl := range l.q {
				if w := time.Until(dl.at); w > 0 {
					time.Sleep(w)
				}
				to.ev.Data(l.remote, dl.chunk)
				a.air.pending.Add(-1)
			}
		}()
		from.mu.Lock()
		from.links["to-"+to.name] = l
		from.mu.Unlock()
		return l
	}
	mk(a, b)
	mk(b, a)
	mtu := a.air.prof.mtu
	a.ev.LinkUp("to-"+b.name, mtu, false)
	b.ev.LinkUp("to-"+a.name, mtu, false)
}

// ---------------------------------------------------------------------------
// Game simulation

type mode int

const (
	broadcast mode = iota // SendPublic, unsigned, TTL limited
	unicast               // SendData to every other player (E2E encrypted)
)

func (m mode) String() string {
	if m == broadcast {
		return "broadcast"
	}
	return "unicast"
}

type player struct {
	idx  int
	node *bitchat.Node
	dev  *device
}

type collector struct {
	mu      sync.Mutex
	lat     []time.Duration
	started time.Time
	active  atomic.Bool
}

func (c *collector) record(sent int64) {
	if !c.active.Load() {
		return
	}
	d := time.Duration(time.Now().UnixNano() - sent)
	c.mu.Lock()
	c.lat = append(c.lat, d)
	c.mu.Unlock()
}

type mesh struct {
	prof    profile
	air     *air
	players []*player
	col     *collector
	lobby   time.Duration // time until everyone sees everyone
	settle  time.Duration // further time until the startup burst drained
	edges   int
}

// buildMesh creates players connected by edges and waits until every player
// sees every other one (and, for unicast, holds a session with it).
func buildMesh(prof profile, n int, edges [][2]int, ttl uint8, sessions bool) (*mesh, error) {
	a := &air{prof: prof}
	m := &mesh{prof: prof, air: a, col: &collector{}, edges: len(edges)}
	for i := range n {
		dev := newDevice(a, fmt.Sprintf("p%02d", i))
		bt, err := ble.New(ble.Config{Driver: dev, QueueLen: 4096})
		if err != nil {
			return nil, err
		}
		id, _ := identity.Generate()
		node, err := bitchat.New(bitchat.Config{
			Identity:              id,
			Nickname:              dev.name,
			Transports:            []transport.Transport{bt},
			TTL:                   ttl,
			DisableMessageSigning: true,
		})
		if err != nil {
			return nil, err
		}
		if err := node.Start(); err != nil {
			return nil, err
		}
		p := &player{idx: i, node: node, dev: dev}
		m.players = append(m.players, p)
		go m.consume(p)
	}
	start := time.Now()
	for _, e := range edges {
		pair(m.players[e[0]].dev, m.players[e[1]].dev)
	}
	deadline := start.Add(5 * time.Minute)
	for _, p := range m.players {
		for _, q := range m.players {
			if p == q {
				continue
			}
			for {
				info, ok := p.node.Peer(q.node.ID())
				if ok && info.Online && (!sessions || info.HasSession) {
					break
				}
				if sessions && ok && info.Online && !info.HasSession {
					p.node.Connect(q.node.ID())
				}
				if time.Now().After(deadline) {
					return m, fmt.Errorf("lobby not ready: %s cannot reach %s", p.dev.name, q.dev.name)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	m.lobby = time.Since(start)
	m.settle = a.waitIdle(3 * time.Minute) // announces + sync burst
	return m, nil
}

func (m *mesh) close() {
	var wg sync.WaitGroup
	for _, p := range m.players {
		wg.Go(func() { p.node.Close() })
	}
	wg.Wait()
}

func (m *mesh) consume(p *player) {
	for ev := range p.node.Events() {
		switch e := ev.(type) {
		case bitchat.PublicMessage:
			if f := strings.Split(e.Text, "|"); len(f) >= 3 {
				if ns, err := strconv.ParseInt(f[2], 10, 64); err == nil {
					m.col.record(ns)
				}
			}
		case bitchat.DataReceived:
			if len(e.Data) >= 16 {
				m.col.record(int64(binary.BigEndian.Uint64(e.Data[8:])))
			}
		}
	}
}

type result struct {
	sent, got     int
	p50, p95, p99 time.Duration
	airKBps       float64 // average airtime used per device
}

// play runs one measurement: every player sends a payload-byte update at hz
// to every other player for dur.
func (m *mesh) play(md mode, hz int, payload int, dur time.Duration) result {
	m.col.mu.Lock()
	m.col.lat = nil
	m.col.mu.Unlock()
	var before int64
	for _, p := range m.players {
		before += p.dev.bytes.Load()
	}
	m.col.active.Store(true)
	var sent atomic.Int64
	var wg sync.WaitGroup
	n := len(m.players)
	stop := time.Now().Add(dur)
	for _, p := range m.players {
		wg.Go(func() {
			tick := time.NewTicker(time.Second / time.Duration(hz))
			defer tick.Stop()
			seq := 0
			// Desynchronise players.
			time.Sleep(time.Duration(mrand.Int64N(int64(time.Second / time.Duration(hz)))))
			for now := range tick.C {
				if now.After(stop) {
					return
				}
				seq++
				ns := time.Now().UnixNano()
				switch md {
				case broadcast:
					head := fmt.Sprintf("%02d|%08d|%019d|", p.idx, seq, ns)
					text := head + strings.Repeat("x", max(0, payload-len(head)))
					if p.node.SendPublic(text) == nil {
						sent.Add(int64(n - 1))
					}
				case unicast:
					buf := make([]byte, payload)
					binary.BigEndian.PutUint64(buf, uint64(p.idx)<<32|uint64(seq))
					binary.BigEndian.PutUint64(buf[8:], uint64(ns))
					for _, q := range m.players {
						if q != p && p.node.SendData(q.node.ID(), buf) == nil {
							sent.Add(1)
						}
					}
				}
			}
		})
	}
	wg.Wait()
	time.Sleep(2 * time.Second) // late arrivals still count
	m.col.active.Store(false)

	var after int64
	for _, p := range m.players {
		after += p.dev.bytes.Load()
	}
	m.col.mu.Lock()
	lat := slices.Clone(m.col.lat)
	m.col.mu.Unlock()
	slices.Sort(lat)
	r := result{sent: int(sent.Load()), got: len(lat)}
	r.airKBps = float64(after-before) / 1000 / (dur + 2*time.Second).Seconds() / float64(n)
	if len(lat) > 0 {
		r.p50 = lat[len(lat)/2]
		r.p95 = lat[len(lat)*95/100]
		r.p99 = lat[len(lat)*99/100]
	}
	// Drain anything still queued before the next run.
	m.air.waitIdle(time.Minute)
	return r
}

// ---------------------------------------------------------------------------
// Topologies

func clique(n int) [][2]int {
	var e [][2]int
	for i := range n {
		for j := i + 1; j < n; j++ {
			e = append(e, [2]int{i, j})
		}
	}
	return e
}

func grid(w, h int) [][2]int {
	var e [][2]int
	for y := range h {
		for x := range w {
			i := y*w + x
			if x+1 < w {
				e = append(e, [2]int{i, i + 1})
			}
			if y+1 < h {
				e = append(e, [2]int{i, i + w})
			}
		}
	}
	return e
}

// ---------------------------------------------------------------------------
// Static measurements

func cpuBench() {
	fmt.Println("## 1. CPU cost per operation (this machine, one core)")
	fmt.Println()
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	pkt := &protocol.Packet{Type: protocol.TypeMessage, TTL: 1, Timestamp: 1, Sender: a.PeerID(), Payload: make([]byte, 64)}
	frame, _ := pkt.Marshal()

	hi := noise.NewInitiator(a, nil)
	hr := noise.NewResponder(b, nil)
	src, dst := hi, hr
	for range 4 {
		msg, _ := src.WriteMessage(nil)
		dst.ReadMessage(msg)
		src, dst = dst, src
	}
	si, _ := hi.Session()
	sr, _ := hr.Session()
	sig, _ := a.Sign(identity.ContextPacket, frame)

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "operation\ttime\tper second")
	op := func(name string, iters int, f func()) {
		start := time.Now()
		for range iters {
			f()
		}
		d := time.Since(start) / time.Duration(iters)
		fmt.Fprintf(tw, "%s\t%v\t%.0f\n", name, d.Round(100*time.Nanosecond), float64(time.Second)/float64(d))
	}
	op("encode + decode 64 B packet", 20000, func() {
		f, _ := pkt.Marshal()
		protocol.Decode(f)
	})
	op("session encrypt + decrypt 64 B", 20000, func() {
		ct, _ := si.Encrypt(nil, make([]byte, 64))
		sr.Decrypt(nil, ct)
	})
	op("ML-DSA-65 sign", 300, func() { a.Sign(identity.ContextPacket, frame) })
	op("ML-DSA-65 verify", 1000, func() { a.Public().Verify(identity.ContextPacket, frame, sig) })
	op("full pqXX handshake (both sides)", 50, func() {
		i := noise.NewInitiator(a, nil)
		r := noise.NewResponder(b, nil)
		s, d := i, r
		for range 4 {
			m, _ := s.WriteMessage(nil)
			d.ReadMessage(m)
			s, d = d, s
		}
	})
	tw.Flush()
	fmt.Println()
}

// bleWrites counts GATT writes for a frame at a given MTU (9-byte header on
// the first chunk, 5 on the rest).
func bleWrites(frame, mtu int) int {
	if frame+9 <= mtu {
		return 1
	}
	rest := frame - (mtu - 9)
	return 1 + (rest+mtu-6)/(mtu-5)
}

func wireBench(payload int) {
	fmt.Printf("## 2. Bytes on air for one %d-byte game update\n\n", payload)
	a, _ := identity.Generate()
	b, _ := identity.Generate()
	rcpt := b.PeerID()
	data := make([]byte, payload)
	rand.Read(data)

	frames := func(p *protocol.Packet) []int {
		f, _ := p.Marshal()
		if len(f) <= 512 {
			return []int{len(f)}
		}
		frags, _ := protocol.Split(p, f, protocol.DefaultFragmentChunk)
		var out []int
		for _, fr := range frags {
			ff, _ := fr.Marshal()
			out = append(out, len(ff))
		}
		return out
	}
	text := strings.Repeat("x", payload)
	unsigned := &protocol.Packet{Type: protocol.TypeMessage, TTL: 1, Sender: a.PeerID(), Payload: []byte(text)}
	signed := &protocol.Packet{Type: protocol.TypeMessage, TTL: 1, Sender: a.PeerID(), Payload: []byte(text)}
	a.SignPacket(signed)
	// SendData: nonce(8) + type(1) + data + tag(16), directed.
	enc := &protocol.Packet{Type: protocol.TypeNoiseEncrypted, TTL: 1, Sender: a.PeerID(), Recipient: &rcpt, Payload: make([]byte, 8+1+payload+16)}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "API\tframes\tbytes\twrites @182\twrites @244\twrites @509\tsent per update")
	row := func(name string, fs []int, perUpdate string) {
		total, w1, w2, w3 := 0, 0, 0, 0
		for _, f := range fs {
			total += f
			w1 += bleWrites(f, 182)
			w2 += bleWrites(f, 244)
			w3 += bleWrites(f, 509)
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%s\n", name, len(fs), total, w1, w2, w3, perUpdate)
	}
	row("SendPublic unsigned (broadcast)", frames(unsigned), "once per neighbour link")
	row("SendPublic signed (default)", frames(signed), "once per neighbour link")
	row("SendData (E2E unicast)", frames(enc), "once per recipient")
	tw.Flush()
	fmt.Println()
	fmt.Println("Frames are padded to 256-byte buckets to hide message length, so a")
	fmt.Println("64-byte update costs 256 bytes. That is 2 GATT writes at MTU 182/244.")
	fmt.Println()
}

// ---------------------------------------------------------------------------

func main() {
	quick := flag.Bool("quick", false, "smaller matrix")
	payload := flag.Int("payload", 64, "game update size in bytes")
	secs := flag.Int("secs", 5, "seconds per measurement")
	flag.Parse()

	fmt.Println("# bitchat-pq multiplayer benchmark")
	fmt.Println()
	cpuBench()
	wireBench(*payload)

	fmt.Println("## 3. Game simulations (simulated radio, real stack)")
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "profile\tassumed per-device airtime\tinterval\tMTU\tnotes")
	for _, p := range profiles {
		fmt.Fprintf(tw, "%s\t%.0f KB/s\t%v\t%d\t%s\n", p.name, p.rate/1000, p.ci, p.mtu, p.note)
	}
	tw.Flush()
	fmt.Println()

	dur := time.Duration(*secs) * time.Second
	type scenario struct {
		label string
		n     int
		edges [][2]int
		ttl   uint8
	}
	scenarios := []scenario{
		{"2 players", 2, clique(2), 1},
		{"4 players, all connected", 4, clique(4), 1},
		{"8 players, all connected", 8, clique(8), 1},
		{"16 players, 4x4 grid (multi-hop)", 16, grid(4, 4), 6},
	}
	rates := []int{10, 20, 30, 60}
	modes := []mode{broadcast, unicast}
	profs := profiles
	if *quick {
		scenarios = scenarios[:3]
		rates = []int{10, 30}
		profs = profiles[1:2]
	}

	out := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(out, "profile\tscenario\tmode\tlobby\tsettle\tHz\tdelivered\tp50\tp95\tp99\tair KB/s/device\t")
	for _, prof := range profs {
		for _, sc := range scenarios {
			for _, md := range modes {
				if md == unicast && sc.n > 8 {
					continue // N^2 sessions; unicast is for small games
				}
				m, err := buildMesh(prof, sc.n, sc.edges, sc.ttl, md == unicast)
				if err != nil {
					fmt.Fprintf(out, "%s\t%s\t%s\t-\t-\t-\t%v\t\t\t\t\t\n", prof.name, sc.label, md, err)
					out.Flush()
					if m != nil {
						m.close()
					}
					continue
				}
				for _, hz := range rates {
					r := m.play(md, hz, *payload, dur)
					pct := 100 * float64(r.got) / float64(max(r.sent, 1))
					fmt.Fprintf(out, "%s\t%s\t%s\t%v\t%v\t%d\t%.1f%%\t%v\t%v\t%v\t%.1f\t\n",
						prof.name, sc.label, md, m.lobby.Round(100*time.Millisecond), m.settle.Round(100*time.Millisecond), hz, pct,
						r.p50.Round(time.Millisecond), r.p95.Round(time.Millisecond), r.p99.Round(time.Millisecond), r.airKBps)
					out.Flush()
					if pct < 80 {
						break // saturated; higher rates only get worse
					}
				}
				m.close()
			}
		}
	}
}
