//go:build darwin && !ios && cgo

package main

// Embed an Info.plist with NSBluetoothAlwaysUsageDescription into the
// binary so macOS (TCC) can prompt for Bluetooth access when the CLI is
// run directly from a terminal.

// #cgo LDFLAGS: -Wl,-sectcreate,__TEXT,__info_plist,${SRCDIR}/Info.plist
import "C"
