//go:build !((linux && !android) || windows || (darwin && cgo))

package ble

import "ella.to/bitchat/transport"

// newPlatformDriver has no built-in implementation on this platform
// (Android, or darwin without cgo). Pass Config.Driver instead; on Android
// use the Kotlin driver through the mobile package.
func newPlatformDriver() (Driver, error) { return nil, transport.ErrUnsupported }
