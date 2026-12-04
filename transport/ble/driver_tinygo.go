//go:build (linux && !android) || windows

package ble

// Pure-Go driver for Linux (BlueZ via D-Bus) and Windows (WinRT), built on
// tinygo.org/x/bluetooth. No cgo.
//
// Limitations inherited from the platform APIs:
//   - the GATT server cannot tell which central wrote a value, and its
//     notifications go to every subscriber, so the whole server role is
//     exposed as one shared link ("srv");
//   - the server cannot learn each subscriber's MTU, so it chunks to
//     DriverConfig.ServerMTU.
//
// On Linux the user needs access to the system D-Bus BlueZ API (usually
// membership in the "bluetooth" group) and BlueZ >= 5.48 with LE
// advertising enabled.

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"tinygo.org/x/bluetooth"
)

const serverLink = "srv"

type tinygoDriver struct {
	adapter *bluetooth.Adapter

	cfg     DriverConfig
	ev      DriverEvents
	svc     bluetooth.UUID
	chr     bluetooth.UUID
	char    bluetooth.Characteristic
	adv     *bluetooth.Advertisement
	stopped chan struct{}

	mu         sync.Mutex
	remotes    map[string]*remotePeripheral // link id -> connection we initiated
	connecting map[string]bool
	failures   map[string]time.Time
}

type remotePeripheral struct {
	dev bluetooth.Device
	ch  bluetooth.DeviceCharacteristic
}

func newPlatformDriver() (Driver, error) {
	return &tinygoDriver{
		adapter:    bluetooth.DefaultAdapter,
		remotes:    map[string]*remotePeripheral{},
		connecting: map[string]bool{},
		failures:   map[string]time.Time{},
		stopped:    make(chan struct{}),
	}, nil
}

func (d *tinygoDriver) Start(cfg DriverConfig, ev DriverEvents) error {
	d.cfg, d.ev = cfg, ev
	var err error
	if d.svc, err = bluetooth.ParseUUID(cfg.ServiceUUID); err != nil {
		return fmt.Errorf("ble: service uuid: %w", err)
	}
	if d.chr, err = bluetooth.ParseUUID(cfg.CharacteristicUUID); err != nil {
		return fmt.Errorf("ble: characteristic uuid: %w", err)
	}
	if err := d.adapter.Enable(); err != nil {
		return fmt.Errorf("ble: enable adapter: %w", err)
	}

	d.adapter.SetConnectionStateHandler(d.onConnection)

	// Peripheral role: GATT service + advertising.
	err = d.adapter.AddService(&bluetooth.Service{
		UUID: d.svc,
		Characteristics: []bluetooth.CharacteristicConfig{{
			Handle: &d.char,
			UUID:   d.chr,
			Flags: bluetooth.CharacteristicReadPermission |
				bluetooth.CharacteristicWritePermission |
				bluetooth.CharacteristicWriteWithoutResponsePermission |
				bluetooth.CharacteristicNotifyPermission,
			WriteEvent: func(_ bluetooth.Connection, _ int, value []byte) {
				d.ev.Data(serverLink, append([]byte(nil), value...))
			},
		}},
	})
	if err != nil {
		return fmt.Errorf("ble: add service: %w", err)
	}
	d.adv = d.adapter.DefaultAdvertisement()
	if err := d.adv.Configure(bluetooth.AdvertisementOptions{
		LocalName:    cfg.LocalName,
		ServiceUUIDs: []bluetooth.UUID{d.svc},
	}); err != nil {
		return fmt.Errorf("ble: configure advertisement: %w", err)
	}
	if err := d.adv.Start(); err != nil {
		return fmt.Errorf("ble: start advertising: %w", err)
	}
	d.ev.LinkUp(serverLink, cfg.ServerMTU, true)

	// Central role.
	go d.scanLoop()
	return nil
}

func (d *tinygoDriver) onConnection(dev bluetooth.Device, st bluetooth.ConnectionState) {
	id := "p:" + dev.Address.String()
	d.mu.Lock()
	r, ours := d.remotes[id]
	if !st.Connected && ours {
		delete(d.remotes, id)
	}
	d.mu.Unlock()
	switch {
	case st.Connected && !ours && !d.isConnecting(id):
		// A central connected to our GATT server: refresh the shared
		// server link so the mesh introduces itself.
		go func() {
			time.Sleep(1500 * time.Millisecond) // give it time to subscribe
			d.ev.LinkUp(serverLink, d.cfg.ServerMTU, true)
		}()
	case !st.Connected && ours && r != nil:
		d.ev.LinkDown(id)
	}
}

func (d *tinygoDriver) isConnecting(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connecting[id]
}

func (d *tinygoDriver) isStopped() bool {
	select {
	case <-d.stopped:
		return true
	default:
		return false
	}
}

func (d *tinygoDriver) scanLoop() {
	for !d.isStopped() {
		var target *bluetooth.Address
		err := d.adapter.Scan(func(a *bluetooth.Adapter, r bluetooth.ScanResult) {
			if d.isStopped() {
				a.StopScan()
				return
			}
			if !r.HasServiceUUID(d.svc) {
				return
			}
			id := "p:" + r.Address.String()
			d.mu.Lock()
			skip := d.remotes[id] != nil || d.connecting[id] ||
				len(d.remotes)+len(d.connecting) >= d.cfg.MaxCentralLinks ||
				time.Since(d.failures[id]) < 30*time.Second
			if !skip {
				d.connecting[id] = true
			}
			d.mu.Unlock()
			if skip {
				return
			}
			addr := r.Address
			target = &addr
			a.StopScan()
		})
		if target != nil {
			d.connect(*target)
		} else if err != nil {
			time.Sleep(2 * time.Second)
		}
		if !d.isStopped() {
			time.Sleep(300 * time.Millisecond)
		}
	}
}

func (d *tinygoDriver) connect(addr bluetooth.Address) {
	id := "p:" + addr.String()
	r, err := d.dial(addr)
	d.mu.Lock()
	delete(d.connecting, id)
	if err != nil {
		d.failures[id] = time.Now()
		d.mu.Unlock()
		return
	}
	d.remotes[id] = r
	d.mu.Unlock()

	mtu := MinMTU
	if m, err := r.ch.GetMTU(); err == nil && int(m)-3 > MinMTU {
		mtu = int(m) - 3
	}
	d.ev.LinkUp(id, mtu, false)
}

func (d *tinygoDriver) dial(addr bluetooth.Address) (*remotePeripheral, error) {
	id := "p:" + addr.String()
	dev, err := d.adapter.Connect(addr, bluetooth.ConnectionParams{
		ConnectionTimeout: bluetooth.NewDuration(10 * time.Second),
	})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*remotePeripheral, error) {
		dev.Disconnect()
		return nil, err
	}
	svcs, err := dev.DiscoverServices([]bluetooth.UUID{d.svc})
	if err != nil {
		return fail(err)
	}
	if len(svcs) == 0 {
		return fail(errors.New("ble: service not found"))
	}
	chars, err := svcs[0].DiscoverCharacteristics([]bluetooth.UUID{d.chr})
	if err != nil {
		return fail(err)
	}
	if len(chars) == 0 {
		return fail(errors.New("ble: characteristic not found"))
	}
	ch := chars[0]
	if err := ch.EnableNotifications(func(buf []byte) {
		d.ev.Data(id, append([]byte(nil), buf...))
	}); err != nil {
		return fail(err)
	}
	return &remotePeripheral{dev: dev, ch: ch}, nil
}

func (d *tinygoDriver) Write(link string, chunk []byte) error {
	if link == serverLink {
		_, err := d.char.Write(chunk) // notifies all subscribed centrals
		return err
	}
	d.mu.Lock()
	r := d.remotes[link]
	d.mu.Unlock()
	if r == nil {
		return errors.New("ble: unknown link")
	}
	_, err := r.ch.WriteWithoutResponse(chunk)
	return err
}

func (d *tinygoDriver) Stop() error {
	if d.isStopped() {
		return nil
	}
	close(d.stopped)
	d.adapter.StopScan()
	if d.adv != nil {
		d.adv.Stop()
	}
	d.mu.Lock()
	remotes := d.remotes
	d.remotes = map[string]*remotePeripheral{}
	d.mu.Unlock()
	for _, r := range remotes {
		r.dev.Disconnect()
	}
	return nil
}
