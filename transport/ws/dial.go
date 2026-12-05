//go:build !js

package ws

import "github.com/coder/websocket"

func dialOptions(cfg ClientConfig) *websocket.DialOptions {
	return &websocket.DialOptions{HTTPHeader: cfg.Header}
}
