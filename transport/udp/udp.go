// Package udp is a LAN transport using IPv4 multicast. Every node on the
// same network segment joining the same group is a neighbour; the group is
// exposed as a single shared link. Pure Go, works on every desktop OS and
// on mobile (where multicast may require extra OS permissions).
package udp

import (
	"errors"
	"net"
	"sync"

	"ella.to/bitchat/transport"
)

// DefaultGroup is the default multicast group and port.
const DefaultGroup = "239.255.66.42:7275"

const linkID transport.LinkID = "lan"

// Config configures the transport.
type Config struct {
	Group     string         // multicast "ip:port" (default DefaultGroup)
	Interface *net.Interface // nil = system default
}

// Transport is a UDP multicast transport.
type Transport struct {
	cfg   Config
	group *net.UDPAddr

	mu      sync.Mutex
	rx      *net.UDPConn
	tx      *net.UDPConn
	closed  bool
	sendErr error // of the last send
	done    chan struct{}
}

// New creates a multicast transport.
func New(cfg Config) (*Transport, error) {
	if cfg.Group == "" {
		cfg.Group = DefaultGroup
	}
	g, err := net.ResolveUDPAddr("udp4", cfg.Group)
	if err != nil {
		return nil, err
	}
	if !g.IP.IsMulticast() {
		return nil, errors.New("udp: group address is not multicast")
	}
	return &Transport{cfg: cfg, group: g, done: make(chan struct{})}, nil
}

// Name implements transport.Transport.
func (t *Transport) Name() string { return "udp" }

// Start implements transport.Transport.
func (t *Transport) Start(h transport.Handler) error {
	rx, err := net.ListenMulticastUDP("udp4", t.cfg.Interface, t.group)
	if err != nil {
		return err
	}
	rx.SetReadBuffer(1 << 20)
	// A separate sending socket keeps the OS default IP_MULTICAST_LOOP=1, so
	// several nodes on one machine can hear each other.
	tx, err := net.ListenUDP("udp4", nil)
	if err != nil {
		rx.Close()
		return err
	}
	t.mu.Lock()
	t.rx, t.tx = rx, tx
	t.mu.Unlock()

	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := rx.ReadFromUDP(buf)
			if err != nil {
				select {
				case <-t.done:
					return
				default:
					continue
				}
			}
			h.Frame(t, linkID, append([]byte(nil), buf[:n]...))
		}
	}()
	h.LinkUp(t, linkID, transport.LinkInfo{Shared: true})
	return nil
}

// Send implements transport.Transport.
func (t *Transport) Send(id transport.LinkID, frame []byte) error {
	if id != linkID {
		return transport.ErrUnknownLink
	}
	t.mu.Lock()
	tx, closed := t.tx, t.closed
	t.mu.Unlock()
	if closed || tx == nil {
		return transport.ErrClosed
	}
	_, err := tx.WriteToUDP(frame, t.group)
	t.mu.Lock()
	t.sendErr = err
	t.mu.Unlock()
	return err
}

// SendErr is why the last frame could not be sent, or nil. A phone may
// receive multicast without being allowed to send it (iOS, for apps without
// the entitlement com.apple.developer.networking.multicast): the transport
// starts there and hears others, but nobody hears it.
func (t *Transport) SendErr() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sendErr
}

// Close implements transport.Transport.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	close(t.done)
	var errs []error
	if t.rx != nil {
		errs = append(errs, t.rx.Close())
	}
	if t.tx != nil {
		errs = append(errs, t.tx.Close())
	}
	return errors.Join(errs...)
}
