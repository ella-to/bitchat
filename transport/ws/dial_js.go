//go:build js

package ws

import "github.com/coder/websocket"

// dialOptions: browsers do not let scripts set WebSocket handshake headers,
// so ClientConfig.Header is ignored under js/wasm.
func dialOptions(ClientConfig) *websocket.DialOptions { return nil }
