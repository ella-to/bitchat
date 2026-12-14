//go:build darwin && cgo

package ble

/*
#cgo CFLAGS: -fobjc-arc -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Foundation -framework CoreBluetooth
#include <stdlib.h>
#include "corebluetooth_darwin.h"
*/
import "C"

import (
	"errors"
	"log/slog"
	"runtime/cgo"
	"sync"
	"unsafe"
)

// coreBluetoothDriver drives CoreBluetooth (macOS and iOS) through the
// Objective-C implementation in corebluetooth_darwin.m.
//
// macOS: the process (or the terminal app running it) needs Bluetooth
// permission; command line binaries should embed an Info.plist with
// NSBluetoothAlwaysUsageDescription (see cmd/bitchat).
// iOS: add NSBluetoothAlwaysUsageDescription and, for background operation,
// the bluetooth-central and bluetooth-peripheral background modes.
type coreBluetoothDriver struct {
	mu     sync.Mutex
	ptr    unsafe.Pointer
	handle cgo.Handle
	ev     DriverEvents
}

func newPlatformDriver() (Driver, error) { return &coreBluetoothDriver{}, nil }

func (d *coreBluetoothDriver) Start(cfg DriverConfig, ev DriverEvents) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ptr != nil {
		return errors.New("ble: already started")
	}
	d.ev = ev
	d.handle = cgo.NewHandle(d)
	svc := C.CString(cfg.ServiceUUID)
	chr := C.CString(cfg.CharacteristicUUID)
	name := C.CString(cfg.LocalName)
	defer C.free(unsafe.Pointer(svc))
	defer C.free(unsafe.Pointer(chr))
	defer C.free(unsafe.Pointer(name))
	d.ptr = C.bc_new(C.uintptr_t(d.handle), svc, chr, name, C.int(cfg.MaxCentralLinks))
	C.bc_start(d.ptr)
	return nil
}

func (d *coreBluetoothDriver) Write(link string, chunk []byte) error {
	d.mu.Lock()
	ptr := d.ptr
	d.mu.Unlock()
	if ptr == nil {
		return errors.New("ble: not started")
	}
	if len(chunk) == 0 {
		return nil
	}
	cl := C.CString(link)
	defer C.free(unsafe.Pointer(cl))
	switch C.bc_write(ptr, cl, unsafe.Pointer(&chunk[0]), C.int(len(chunk))) {
	case 0:
		return nil
	case -2:
		return errors.New("ble: link queue full")
	default:
		return errors.New("ble: unknown link")
	}
}

// Boost implements Booster. Only the peripheral side may ask, so the other
// phone does it for the links we made to it; both see the same traffic.
func (d *coreBluetoothDriver) Boost(link string, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ptr == nil {
		return
	}
	cl := C.CString(link)
	defer C.free(unsafe.Pointer(cl))
	v := C.int(0)
	if on {
		v = 1
	}
	C.bc_boost(d.ptr, cl, v)
}

func (d *coreBluetoothDriver) Stop() error {
	d.mu.Lock()
	ptr := d.ptr
	d.ptr = nil
	d.mu.Unlock()
	if ptr == nil {
		return nil
	}
	C.bc_stop(ptr) // synchronous: no callbacks after this returns
	C.bc_free(ptr)
	d.handle.Delete()
	return nil
}

func driverFromHandle(h C.uintptr_t) *coreBluetoothDriver {
	return cgo.Handle(h).Value().(*coreBluetoothDriver)
}

//export goBCLinkUp
func goBCLinkUp(h C.uintptr_t, link *C.char, mtu C.int) {
	driverFromHandle(h).ev.LinkUp(C.GoString(link), int(mtu), false)
}

//export goBCLinkDown
func goBCLinkDown(h C.uintptr_t, link *C.char) {
	driverFromHandle(h).ev.LinkDown(C.GoString(link))
}

//export goBCData
func goBCData(h C.uintptr_t, link *C.char, data unsafe.Pointer, n C.int) {
	driverFromHandle(h).ev.Data(C.GoString(link), C.GoBytes(data, n))
}

//export goBCLog
func goBCLog(_ C.uintptr_t, msg *C.char) {
	slog.Debug("corebluetooth", "msg", C.GoString(msg))
}
