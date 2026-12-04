// Package ws is a WebSocket transport for linking meshes over the internet
// through public relays (see cmd/bitchat-relay).
//
// Each WebSocket connection is one link; every binary message is one
// bitchat-pq frame. Server is an http.Handler accepting many clients with
// abuse limits (connection caps, frame size, per-connection rate limits).
// Client dials a relay URL and reconnects with exponential backoff.
//
// Relays need no trust: private traffic is end-to-end encrypted and public
// traffic is signed, so a relay can only drop or delay frames.
package ws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"ella.to/bitchat/transport"
)

const (
	defaultMaxFrame   = 64 * 1024
	writeTimeout      = 15 * time.Second
	pingInterval      = 30 * time.Second
	defaultQueueLen   = 512
	defaultRateFrames = 300       // frames per second per connection
	defaultRateBytes  = 512 << 10 // bytes per second per connection
)

// link is one WebSocket connection.
type link struct {
	id     transport.LinkID
	c      *websocket.Conn
	q      chan []byte
	done   chan struct{}
	once   sync.Once
	remote string
}

func (l *link) close(code websocket.StatusCode, reason string) {
	l.once.Do(func() {
		close(l.done)
		l.c.Close(code, reason)
	})
}

func (l *link) writer() {
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	for {
		select {
		case <-l.done:
			return
		case f := <-l.q:
			ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
			err := l.c.Write(ctx, websocket.MessageBinary, f)
			cancel()
			if err != nil {
				l.close(websocket.StatusGoingAway, "write failed")
				return
			}
		case <-ping.C:
			ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
			err := l.c.Ping(ctx)
			cancel()
			if err != nil {
				l.close(websocket.StatusGoingAway, "ping failed")
				return
			}
		}
	}
}

func (l *link) send(frame []byte) error {
	select {
	case <-l.done:
		return transport.ErrUnknownLink
	case l.q <- frame:
		return nil
	default:
		return transport.ErrQueueFull
	}
}

// bucket is a token-bucket rate limiter.
type bucket struct {
	rate, burst, tokens float64
	last                time.Time
}

func newBucket(rate float64) *bucket {
	return &bucket{rate: rate, burst: rate * 2, tokens: rate * 2, last: time.Now()}
}

func (b *bucket) take(n float64) bool {
	if b.rate <= 0 {
		return true
	}
	now := time.Now()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// readLoop delivers frames until the connection fails.
func readLoop(t transport.Transport, h transport.Handler, l *link, frames, bytes *bucket) {
	defer l.close(websocket.StatusNormalClosure, "")
	for {
		typ, data, err := l.c.Read(context.Background())
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		if frames != nil && (!frames.take(1) || !bytes.take(float64(len(data)))) {
			continue // over the rate limit: drop
		}
		h.Frame(t, l.id, data)
	}
}

// ServerConfig configures a Server. Zero values select defaults.
type ServerConfig struct {
	MaxConns     int     // total connections (default 1000)
	MaxPerIP     int     // connections per remote IP (default 8)
	MaxFrameSize int     // bytes (default 64 KiB)
	RateFrames   float64 // frames/s per connection (default 300; <0 = unlimited)
	RateBytes    float64 // bytes/s per connection (default 512 KiB; <0 = unlimited)
	// TrustProxy uses X-Forwarded-For / X-Real-IP for per-IP limits.
	TrustProxy bool
}

// Server accepts WebSocket clients; each connection is a link.
type Server struct {
	cfg    ServerConfig
	mu     sync.Mutex
	h      transport.Handler
	links  map[transport.LinkID]*link
	perIP  map[string]int
	closed bool
	seq    atomic.Uint64
	total  atomic.Uint64
}

// NewServer creates a server transport. Mount it on an HTTP mux.
func NewServer(cfg ServerConfig) *Server {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 1000
	}
	if cfg.MaxPerIP <= 0 {
		cfg.MaxPerIP = 8
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = defaultMaxFrame
	}
	if cfg.RateFrames == 0 {
		cfg.RateFrames = defaultRateFrames
	}
	if cfg.RateBytes == 0 {
		cfg.RateBytes = defaultRateBytes
	}
	return &Server{cfg: cfg, links: map[transport.LinkID]*link{}, perIP: map[string]int{}}
}

// Name implements transport.Transport.
func (s *Server) Name() string { return "ws-server" }

// Start implements transport.Transport.
func (s *Server) Start(h transport.Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.h = h
	return nil
}

// Conns returns the number of connected clients and the total accepted.
func (s *Server) Conns() (current int, total uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.links), s.total.Load()
}

func (s *Server) remoteIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if v := r.Header.Get("X-Real-IP"); v != "" {
			return v
		}
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			first, _, _ := strings.Cut(v, ",")
			return strings.TrimSpace(first)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ServeHTTP upgrades the request and runs the connection as a link.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := s.remoteIP(r)
	s.mu.Lock()
	h := s.h
	switch {
	case s.closed || h == nil:
		s.mu.Unlock()
		http.Error(w, "relay not running", http.StatusServiceUnavailable)
		return
	case len(s.links) >= s.cfg.MaxConns:
		s.mu.Unlock()
		http.Error(w, "relay full", http.StatusServiceUnavailable)
		return
	case s.perIP[ip] >= s.cfg.MaxPerIP:
		s.mu.Unlock()
		http.Error(w, "too many connections from your address", http.StatusTooManyRequests)
		return
	}
	s.perIP[ip]++
	s.mu.Unlock()
	release := func() {
		s.mu.Lock()
		if s.perIP[ip]--; s.perIP[ip] <= 0 {
			delete(s.perIP, ip)
		}
		s.mu.Unlock()
	}

	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		release()
		return
	}
	c.SetReadLimit(int64(s.cfg.MaxFrameSize))
	l := &link{
		id:     transport.LinkID(fmt.Sprintf("ws:%s#%d", ip, s.seq.Add(1))),
		c:      c,
		q:      make(chan []byte, defaultQueueLen),
		done:   make(chan struct{}),
		remote: ip,
	}
	s.mu.Lock()
	s.links[l.id] = l
	s.mu.Unlock()
	s.total.Add(1)
	go l.writer()
	h.LinkUp(s, l.id, transport.LinkInfo{})

	var fb, bb *bucket
	if s.cfg.RateFrames > 0 || s.cfg.RateBytes > 0 {
		fb, bb = newBucket(max(s.cfg.RateFrames, 0)), newBucket(max(s.cfg.RateBytes, 0))
	}
	readLoop(s, h, l, fb, bb)

	s.mu.Lock()
	delete(s.links, l.id)
	s.mu.Unlock()
	release()
	h.LinkDown(s, l.id)
}

// Send implements transport.Transport.
func (s *Server) Send(id transport.LinkID, frame []byte) error {
	s.mu.Lock()
	l := s.links[id]
	s.mu.Unlock()
	if l == nil {
		return transport.ErrUnknownLink
	}
	return l.send(frame)
}

// Close implements transport.Transport.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	links := s.links
	s.links = map[transport.LinkID]*link{}
	s.mu.Unlock()
	for _, l := range links {
		l.close(websocket.StatusGoingAway, "relay shutting down")
	}
	return nil
}

// ClientConfig configures a Client.
type ClientConfig struct {
	MaxFrameSize int           // default 64 KiB
	MinBackoff   time.Duration // default 1s
	MaxBackoff   time.Duration // default 60s
	Header       http.Header   // extra handshake headers
}

// Client keeps a connection to one relay URL (ws:// or wss://).
type Client struct {
	url    string
	cfg    ClientConfig
	mu     sync.Mutex
	h      transport.Handler
	cur    *link
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewClient creates a client transport for a relay URL.
func NewClient(url string, cfg ClientConfig) *Client {
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = defaultMaxFrame
	}
	if cfg.MinBackoff <= 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = time.Minute
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{url: url, cfg: cfg, ctx: ctx, cancel: cancel}
}

// Name implements transport.Transport.
func (c *Client) Name() string { return "ws:" + c.url }

// Connected reports whether the relay connection is up.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur != nil
}

// Start implements transport.Transport.
func (c *Client) Start(h transport.Handler) error {
	c.mu.Lock()
	if c.h != nil {
		c.mu.Unlock()
		return errors.New("ws: already started")
	}
	c.h = h
	c.mu.Unlock()
	c.wg.Add(1)
	go c.run()
	return nil
}

func (c *Client) run() {
	defer c.wg.Done()
	backoff := c.cfg.MinBackoff
	for c.ctx.Err() == nil {
		dctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
		conn, _, err := websocket.Dial(dctx, c.url, &websocket.DialOptions{HTTPHeader: c.cfg.Header})
		cancel()
		if err != nil {
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, c.cfg.MaxBackoff)
			continue
		}
		backoff = c.cfg.MinBackoff
		conn.SetReadLimit(int64(c.cfg.MaxFrameSize))
		l := &link{id: transport.LinkID("relay:" + c.url), c: conn, q: make(chan []byte, defaultQueueLen), done: make(chan struct{})}
		c.mu.Lock()
		c.cur = l
		h := c.h
		c.mu.Unlock()
		go l.writer()
		h.LinkUp(c, l.id, transport.LinkInfo{})
		go func() {
			select {
			case <-c.ctx.Done():
				l.close(websocket.StatusNormalClosure, "")
			case <-l.done:
			}
		}()
		readLoop(c, h, l, nil, nil)
		c.mu.Lock()
		c.cur = nil
		c.mu.Unlock()
		h.LinkDown(c, l.id)
	}
}

// Send implements transport.Transport.
func (c *Client) Send(id transport.LinkID, frame []byte) error {
	c.mu.Lock()
	l := c.cur
	c.mu.Unlock()
	if l == nil || l.id != id {
		return transport.ErrUnknownLink
	}
	return l.send(frame)
}

// Close implements transport.Transport.
func (c *Client) Close() error {
	c.cancel()
	c.wg.Wait()
	return nil
}
