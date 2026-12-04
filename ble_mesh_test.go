package bitchat

import (
	"sync"
	"testing"
	"time"

	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
)

// radioDriver is a fake BLE radio used to run the real ble.Transport
// (chunking, queues, reassembly) under a mesh with tiny MTUs.
type radioDriver struct {
	mu    sync.Mutex
	ev    ble.DriverEvents
	peers map[string]radioPeer
	ready chan struct{}
}

type radioPeer struct {
	d    *radioDriver
	link string
}

func newRadioDriver() *radioDriver {
	return &radioDriver{peers: map[string]radioPeer{}, ready: make(chan struct{})}
}

func (d *radioDriver) Start(_ ble.DriverConfig, ev ble.DriverEvents) error {
	d.ev = ev
	close(d.ready)
	return nil
}

func (d *radioDriver) Write(link string, chunk []byte) error {
	d.mu.Lock()
	p, ok := d.peers[link]
	d.mu.Unlock()
	if !ok {
		return transport.ErrUnknownLink
	}
	p.d.ev.Data(p.link, append([]byte(nil), chunk...))
	return nil
}

func (d *radioDriver) Stop() error { return nil }

func pairRadios(a, b *radioDriver, la, lb string, mtu int) {
	<-a.ready
	<-b.ready
	a.mu.Lock()
	a.peers[la] = radioPeer{b, lb}
	a.mu.Unlock()
	b.mu.Lock()
	b.peers[lb] = radioPeer{a, la}
	b.mu.Unlock()
	a.ev.LinkUp(la, mtu, false)
	b.ev.LinkUp(lb, mtu, false)
}

func TestMeshOverBLETransport(t *testing.T) {
	names := []string{"A", "B", "C"}
	drivers := map[string]*radioDriver{}
	nodes := map[string]*testNode{}
	for _, nm := range names {
		drv := newRadioDriver()
		bt, err := ble.New(ble.Config{Driver: drv})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := identity.Generate()
		n, err := New(Config{Identity: id, Nickname: nm, Transports: []transport.Transport{bt}, RelayJitter: 5 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		tn := &testNode{Node: n, name: nm, evs: make(chan Event, 1000)}
		go func() {
			for ev := range n.Events() {
				tn.evs <- ev
			}
		}()
		if err := n.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		drivers[nm], nodes[nm] = drv, tn
	}
	pairRadios(drivers["A"], drivers["B"], "p:B", "c:A", 23)  // minimum ATT MTU
	pairRadios(drivers["B"], drivers["C"], "p:C", "c:B", 182) // typical iOS MTU

	waitPeer(t, nodes["A"], nodes["C"].ID())
	waitPeer(t, nodes["C"], nodes["A"].ID()) // C needs A's key to verify
	nodes["A"].SendPublic("over ble")
	waitFor(t, nodes["C"], 10*time.Second, func(m PublicMessage) bool { return m.Text == "over ble" && m.Verified })
	if _, err := nodes["C"].SendPrivate(nodes["A"].ID(), "pq over ble"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, nodes["A"], 20*time.Second, func(m PrivateMessage) bool { return m.Text == "pq over ble" })
}
