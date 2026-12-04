# Guide

Mobile: [Android](platform/android/GUIDE.md) · [iOS / macOS](platform/ios/GUIDE.md) · runnable code: [examples/](examples)

```sh
go get ella.to/bitchat      # Go 1.26+
```

## 30-second version

```go
package main

import (
	"bufio"
	"fmt"
	"os"

	"ella.to/bitchat"
	"ella.to/bitchat/identity"
	"ella.to/bitchat/transport"
	"ella.to/bitchat/transport/ble"
)

func main() {
	id, _ := identity.LoadOrCreate("me.id")
	bt, _ := ble.New(ble.Config{})

	node, _ := bitchat.New(bitchat.Config{
		Identity:   id,
		Nickname:   "ali",
		Transports: []transport.Transport{bt},
	})
	node.Start()
	defer node.Close()

	go func() {
		for ev := range node.Events() {
			if m, ok := ev.(bitchat.PublicMessage); ok {
				fmt.Printf("<%s> %s\n", m.Nickname, m.Text)
			}
		}
	}()

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		node.SendPublic(in.Text())
	}
}
```

---

## Identity

```go
id, err := identity.LoadOrCreate("me.id")   // file = 32-byte hex seed, mode 0600
id, err := identity.Generate()               // in memory
id, err := identity.FromSeed(seed)           // seed from Keychain / Keystore / KMS

id.PeerID()                   // 8-byte mesh address, e.g. 3099a72dc4793b3d
id.Public().FingerprintHex()  // 32-byte SHA-256, show it for verification
id.Seed()                     // back it up = back up the identity
```

## Events

```go
for ev := range node.Events() {
	switch e := ev.(type) {
	case bitchat.PeerJoined:         // e.Peer.ID, e.Peer.Nickname, e.Peer.Fingerprint
	case bitchat.PeerUpdated:        // nickname changed
	case bitchat.PeerLeft:           // e.PeerID, e.TimedOut
	case bitchat.PublicMessage:      // e.ID, e.From, e.Nickname, e.Text, e.Timestamp, e.Verified
	case bitchat.PrivateMessage:     // e.ID, e.From, e.Nickname, e.Text, e.Timestamp
	case bitchat.Delivered:          // e.PeerID, e.MessageID
	case bitchat.ReadReceipt:        // e.PeerID, e.MessageID
	case bitchat.FileReceived:       // e.File.Name, e.File.MIME, e.File.Content, e.Private
	case bitchat.DataReceived:       // e.From, e.Data
	case bitchat.SessionEstablished: // e.PeerID, e.Fingerprint, e.HandshakeHash
	case bitchat.SendFailed:         // e.PeerID, e.MessageID, e.Reason
	case bitchat.LinkChanged:        // e.Transport, e.Link, e.Up
	}
}
```

Events are queued, so the mesh never blocks on you. The channel closes on `node.Close()`.

## Send

```go
node.SendPublic("hello everyone")                          // signed, flooded

msgID, _ := node.SendPrivate(peer, "hi")                    // E2E, handshakes on first use
node.SendReadReceipt(peer, msgID)                          // after you display it

fileID, _ := node.SendPublicFile("map.png", "image/png", data)          // ≤ 1 MiB
fileID, _ := node.SendPrivateFile(peer, "key.txt", "text/plain", data)

node.SendData(peer, []byte(`{"kind":"ping"}`))             // your own protocol, E2E
node.Connect(peer)                                         // pre-warm a session
node.SetNickname("ali2")
```

`peer` is a `bitchat.PeerID`:

```go
peer, err := bitchat.ParsePeerID("3099a72dc4793b3d")
peer := event.From                   // or any event / PeerInfo
```

## Peers

```go
for _, p := range node.Peers() {
	fmt.Println(p.ID, p.Nickname, p.Online, p.Direct, p.HasSession, p.LastSeen)
}

p, ok := node.Peer(peer)
```

Verify a contact in person:

```go
// Both phones show this; it must match.
fmt.Println(p.Fingerprint)

// Or compare the session hash (same on both ends, unique per session).
case bitchat.SessionEstablished:
	fmt.Printf("%x\n", e.HandshakeHash[:8])
```

## Transports

```go
import (
	"ella.to/bitchat/transport/ble"
	"ella.to/bitchat/transport/memory"
	"ella.to/bitchat/transport/udp"
)

bt, err := ble.New(ble.Config{})          // macOS, iOS, Linux, Windows
lan, err := udp.New(udp.Config{})         // LAN multicast, anywhere

bitchat.New(bitchat.Config{
	Identity:   id,
	Transports: []transport.Transport{bt, lan},   // bridge BLE and LAN
})

node.AddTransport(t)                      // also works after Start
```

BLE options:

```go
ble.New(ble.Config{
	MaxCentralLinks: 6,     // outgoing connections
	ServerMTU:       180,   // Linux/Windows GATT server chunk size
	LocalName:       "",    // advertised name (empty = anonymous)
	Driver:          nil,   // nil = built-in; set for Android / custom radios
})
```

## Config

```go
bitchat.Config{
	Identity:              id,                 // required
	Nickname:              "ali",
	Transports:            ts,
	AnnounceInterval:      30 * time.Second,   // presence (~6.5 KB each)
	PeerTimeout:           90 * time.Second,
	DisableMessageSigning: false,              // true saves 3.3 KB per public message
	MaxFrameSize:          512,                // bigger frames are fragmented
	RelayJitter:           80 * time.Millisecond,
	HandshakeTimeout:      30 * time.Second,
	MaxClockSkew:          10 * time.Minute,   // negative disables
	Logger:                slog.Default(),
}
```

## Your own transport

```go
type Transport interface {
	Name() string
	Start(h transport.Handler) error             // call h.LinkUp / h.LinkDown / h.Frame
	Send(id transport.LinkID, frame []byte) error
	Close() error
}
```

```go
h.LinkUp(t, "conn-1", transport.LinkInfo{})          // new neighbour
h.Frame(t, "conn-1", frame)                          // a complete frame arrived
h.LinkDown(t, "conn-1")
transport.LinkInfo{Shared: true}                     // one link reaches many (multicast)
```

Full TCP version: [examples/06-tcp-transport](examples/06-tcp-transport).

## Your own BLE radio

The native radio only moves chunks. Go handles chunking, routing and crypto.

```go
type Driver interface {
	Start(cfg ble.DriverConfig, ev ble.DriverEvents) error   // advertise + serve + scan + connect
	Write(link string, chunk []byte) error                    // one GATT write/notify, in order
	Stop() error
}

ev.LinkUp("p:AA:BB", mtu-3, false)   // after subscribe; mtu = negotiated ATT MTU
ev.Data("p:AA:BB", value)            // every notification / write received
ev.LinkDown("p:AA:BB")

bt, _ := ble.New(ble.Config{Driver: myDriver})
```

GATT layout: service `ble.ServiceUUID`, one characteristic `ble.CharacteristicUUID`
with read | write | write-without-response | notify.
Full fake radio: [examples/07-custom-ble-driver](examples/07-custom-ble-driver).

## Test without hardware

```go
net := memory.NewNetwork()
net.Latency = 5 * time.Millisecond
net.Loss = 0.05

a := mustNode(net.Endpoint("a"))
b := mustNode(net.Endpoint("b"))
c := mustNode(net.Endpoint("c"))
net.Connect("a", "b")
net.Connect("b", "c")       // a ↔ c only through b
net.Disconnect("a", "b")
```

## CLI

```sh
go run ./cmd/bitchat -nick ali                   # BLE
go run ./cmd/bitchat -nick ali -ble=false -lan   # LAN
```

```
hello                     broadcast
/msg bob hi               private
/peers  /connect bob  /nick ali  /whoami  /quit
```

## Sizes to know

| what | bytes |
|---|---|
| peer ID / fingerprint | 8 / 32 |
| ML-KEM-768 public key | 1184 |
| ML-DSA-65 public key / signature | 1952 / 3309 |
| announce | ~6.5 K |
| handshake (4 messages, once per peer) | ~17.5 K |
| private message overhead | 24 |
| max message / file | 32 K / 1 M |
| max hops (TTL) | 7 |
