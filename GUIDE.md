# Guide

Mobile: [Android](platform/android/GUIDE.md) · [iOS / macOS](platform/ios/GUIDE.md) · runnable code: [examples/](examples)

Building an app (or pointing a coding agent at one)? Read [AGENTS.md](AGENTS.md) first:
the lifecycle, what to save, the settings to turn on, and the mistakes to avoid.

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

## App lifecycle: restore, run, save

The library keeps keys in memory. Your app must save them, or messages sent
to you while the app was closed cannot be read. Full program:
[examples/18-app-lifecycle](examples/18-app-lifecycle).

```go
node, _ := bitchat.New(cfg)

node.ImportContacts(contacts)       // 1. restore BEFORE Start
node.ImportGroups(groups)
node.ImportReplayState(replay)
node.ImportCarried(carried)
node.Start()

for ev := range node.Events() {     // 2. save when the node says so
	switch ev.(type) {
	case bitchat.ContactsChanged:
		b, _ := node.ExportContacts()       // secrets: encrypt at rest
		write("contacts", b)
	case bitchat.GroupJoined, bitchat.GroupUpdated, bitchat.GroupRemoved:
		b, _ := node.ExportGroups()         // secrets
		write("groups", b)
	case bitchat.PrivateMessage:
		b, _ := node.ExportReplayState()    // no secrets
		write("replay", b)
	}
}

// 3. on background / exit: save all four (ExportCarried too), then node.Close() on exit
```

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
	case bitchat.Sent:               // it left this device: e.MessageID, e.Transports
	case bitchat.Delivered:          // e.PeerID, e.MessageID
	case bitchat.ReadReceipt:        // e.PeerID, e.MessageID
	case bitchat.FileReceived:       // e.File.Name, e.File.MIME, e.File.Content, e.Private
	case bitchat.DataReceived:       // e.From, e.Data
	case bitchat.SessionEstablished: // e.PeerID, e.Fingerprint, e.HandshakeHash
	case bitchat.SendFailed:         // e.PeerID, e.MessageID, e.Reason
	case bitchat.LinkChanged:        // e.Transport, e.Link, e.Up
	case bitchat.ContactsChanged:    // save ExportContacts now

	case bitchat.ChannelMessage:     // e.Channel, e.From, e.Nickname, e.Text, e.Verified
	case bitchat.ChannelFileReceived: // e.Channel, e.From, e.Nickname, e.File, e.Verified
	case bitchat.GroupJoined:        // e.Group.ID, e.Group.Name, e.Group.Members
	case bitchat.GroupUpdated:       // e.Group (new epoch / roster)
	case bitchat.GroupRemoved:       // e.GroupID
	case bitchat.GroupMessage:       // e.GroupID, e.From, e.Nickname, e.Text, e.Verified
	case bitchat.VoiceFrame:         // e.BurstID, e.Seq, e.Codec, e.Frames, e.Private
	case bitchat.VoiceEnd:           // e.BurstID, e.Verified, e.Packets
	}
}
```

Events are queued, so the mesh never blocks on you. The channel closes on `node.Close()`.

Messages arrive in arrival order, not in the order they were sent (a mesh
reorders, and a courier delivers late). Sort when you show them:

```go
sort.SliceStable(conversation, func(i, j int) bool {       // stable: ties keep arrival order
	return conversation[i].Timestamp.Before(conversation[j].Timestamp)   // sender's clock, authenticated
})
```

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

### Which way messages go

A peer may be in reach over Bluetooth, the local network and a relay or two.
By default a message goes where the peer was heard lately. To be surer:

```go
node.SetRoutes(bitchat.Routes{Mode: bitchat.RouteEverywhere})   // every way at once

node.SetRoutes(bitchat.Routes{                                  // one after the other
	Mode:  bitchat.RouteInOrder,
	Order: []string{"ble", "udp", "ws:wss://b.example/ws", "ws:wss://a.example/ws"},   // Transport.Name()
})
```

In order, the next way is tried when no receipt came for 3 seconds, and all
ways after the last. Either way, a message that stays without a receipt is at
last left with couriers (below). The receiver shows one copy and acknowledges
every one, so copies only cost traffic. `Sent` tells when a message really
left, and over what; while there is no link, it does not come. Set it from the
start with `Config.Routes`.

## Offline peers (couriers)

Nothing to do: a private message to a known peer who is offline is stored
by courier nodes (relays, or any node with `Courier: true`) and delivered
when they come back.

```go
bitchat.Config{Courier: true}           // this node stores envelopes for others

case bitchat.PrivateMessage:
	if e.ViaCourier { /* sent while you were away */ }
```

Peers that have talked live exchange *offline keys* that ratchet every hour:
an offline message older than 26 hours cannot be decrypted by anyone, even
with every key from both phones. Those keys must survive a restart:

```go
// after SessionEstablished, and when going to the background
contacts, _ := node.ExportContacts()     // secrets inside: store encrypted
replay, _ := node.ExportReplayState()    // no secrets, ~8 bytes per delivered message

// before node.Start()
node.ImportContacts(contacts)
node.ImportReplayState(replay)           // a recorded message cannot be replayed after a restart
```

A peer you never had a session with gets an envelope sealed to its
long-term key instead (readable later by whoever steals that key):

```go
bitchat.Config{RequireOfflineForwardSecrecy: true}   // never do that; wait for a session
```

## Identity: IDs are addresses, fingerprints are identities

```go
node.ID()            // 8 bytes: routes packets, not proof of who someone is
node.Fingerprint()   // 32 bytes (64 hex): exchange THIS for contacts

id, _ := node.PinFingerprint(theirFingerprint)   // keys for that ID must hash to it
id, _ := node.AcceptInvite(invite)               // an invite pins the fingerprint too
id, _ := node.AddPeer(theirPublicIdentity, "bob") // or pin the full keys
```

## Internet relays

```go
import "ella.to/bitchat/transport/ws"

relay := ws.NewClient("wss://relay.example/ws", ws.ClientConfig{})   // reconnects by itself
bitchat.New(bitchat.Config{Identity: id, Transports: []transport.Transport{bt, relay}})
```

Host one (or `go run ./cmd/bitchat-relay -listen :8080`):

```go
server := ws.NewServer(ws.ServerConfig{MaxConns: 1000, MaxPerIP: 8})
node, _ := bitchat.New(bitchat.Config{
	Identity:     id,
	Nickname:     "relay",
	Transports:   []transport.Transport{server},
	Courier:      true,
	Capabilities: protocol.CapRelay,
})
node.Start()
http.Handle("/ws", server)
http.ListenAndServe(":8080", nil)
```

## Hops, pinned contacts, carried messages

```go
bitchat.Config{TTL: 3}                    // messages travel at most 3 radio hops
node.SetTTL(15)                           // change it at runtime (re-announces)

node.AddPeer(pub, "bob")                  // pin keys verified out of band (QR code)
pub, ok := node.PeerIdentity(peer)        // ... and persist them for next time

node.SendPrivateID(peer, myID, "hi")      // resend with the same ID: receivers dedupe
node.SendGroupFile(gid, "a.jpg", "image/jpeg", data)   // case bitchat.GroupFileReceived

blob, _ := node.ExportCarried()           // envelopes + gossip held for others
node.ImportCarried(blob)                  // before Start, after a restart
```

Relays: `bitchat.Config{Transparent: true}` forwards without spending hops
(`bitchat-relay -transparent`, the default).

## Groups

```go
gid, _ := node.CreateGroup("hiking", bob, carol)   // keys go out over PQ sessions
node.SendGroup(gid, "meet at 7am")

node.AddGroupMembers(gid, dave)                    // creator only, rotates key
node.RemoveGroupMembers(gid, carol)                // carol can't read new messages
node.Groups()                                      // []GroupInfo

blob, _ := node.ExportGroups()                     // keys inside: store encrypted
node.ImportGroups(blob)
```

## Channels

```go
import "ella.to/bitchat/geohash"

node.JoinChannel("general")
node.SendChannel("general", "hi all")

here := bitchat.GeohashChannel(43.65, -79.38, geohash.Neighborhood)  // "geo:dpz83d"
node.JoinChannel(bitchat.NearbyChannels(43.65, -79.38, geohash.Neighborhood)...)  // cell + 8 around
node.SendChannel(here, "coffee?")

node.JoinChannel("*")    // everything
```

Levels: `geohash.Region` (2) · `Province` (4) · `City` (5) · `Neighborhood` (6) · `Block` (7).

## Voice (push-to-talk)

You encode the audio (Opus, …). bitchat moves the frames.

```go
vs := node.StartVoice(nil, protocol.CodecOpus)   // public, 3 hops
vs := node.StartVoice(&peer, protocol.CodecOpus) // private, encrypted
for frame := range opusFrames {
	vs.Write(frame)
}
vs.Close()                                       // final packet signs the whole burst

case bitchat.VoiceFrame:  jitter.Push(e.Seq, e.Frames)
case bitchat.VoiceEnd:    fmt.Println("authentic:", e.Verified)
```

## Privacy mode (rotating peer IDs)

```go
bitchat.Config{Identity: id, Privacy: true}   // PrivacyEpoch defaults to 15 min

node.ID()        // stable identity (share with friends)
node.Address()   // what is on the air right now (changes every epoch)

// Anyone you have had a session with keeps recognising you.
blob, _ := node.ExportContacts()   // keep recognition secrets across restarts
node.ImportContacts(blob)
```

A privacy-mode node only talks to contacts: it does not answer strangers
(the reply would name it) and does not connect to addresses it cannot
recognise. New contacts pair with an invite:

```go
invite, _ := alice.CreateInvite(0)        // 65 bytes: show as a QR code (valid 24 h, one use)
peerID, _ := bob.AcceptInvite(invite)     // session opens by itself when alice is nearby

bitchat.Config{Privacy: true, PrivacyAnswerStrangers: true}   // old behaviour: anyone can connect
```

A privacy-mode node can also start a session itself with any peer whose
identity it knows (`node.Connect(id)`); only that peer learns who it is.

Strangers show up as `PeerInfo{Anonymous: true}`. Privacy mode turns off
broadcast signatures and courier envelopes, because both would reveal your
identity.

## Peers

```go
for _, p := range node.Peers() {
	fmt.Println(p.ID, p.Nickname, p.Online, p.Direct, p.HasSession, p.LastSeen)
}

p, ok := node.Peer(peer)

r := node.Reach()   // r.People online, r.By["ble"], r.By["ws:wss://…"], r.Further (through others)
```

Relays are peers too (`protocol.CapRelay` in `p.Capabilities`), but no people: `Reach` leaves them out.
Someone in reach over two transports counts for both in `By`, once in `People`.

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
	RejectUnsigned:        false,              // true drops broadcasts without a valid signature
	PrivateOnly:           false,              // true refuses public messages, channels and files: not shown, relayed or kept
	MaxFrameSize:          512,                // bigger frames are fragmented
	RelayJitter:           80 * time.Millisecond,
	HandshakeTimeout:      30 * time.Second,
	MaxClockSkew:          10 * time.Minute,   // future skew; negative disables
	SyncWindow:            30 * time.Minute,   // gossip sync + max packet age
	SyncInterval:          30 * time.Second,   // negative disables sync
	RekeyInterval:         10 * time.Minute,   // session key ratchet
	SessionMaxAge:         24 * time.Hour,     // then a fresh handshake
	Routes:                bitchat.Routes{},   // which way messages go
	Courier:               false,              // store messages for offline peers
	DisableCourier:        false,              // never send envelopes
	RequireOfflineForwardSecrecy: false,       // true: offline messages only under ratcheting keys
	Privacy:               false,              // rotating addresses
	PrivacyEpoch:          15 * time.Minute,
	PrivacyAnswerStrangers: false,             // true: anyone can open a session (reveals identity)
	VoiceTTL:              3,                  // public voice hops
	Capabilities:          0,                  // protocol.CapRelay for relays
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

## Stats

```go
s := node.Stats()   // Links, Peers, OnlinePeers, Sessions, Groups, SyncItems, CourierEnvelopes, …
```

## CLI

```sh
go run ./cmd/bitchat -nick ali                                # BLE
go run ./cmd/bitchat -nick ali -ble=false -lan                # LAN
go run ./cmd/bitchat -nick ali -relay ws://localhost:8080/ws  # relay
go run ./cmd/bitchat -nick ali -privacy
```

```
hello                     broadcast
/msg bob hi               private
/join general  /c general hi  /geo 43.65 -79.38
/gcreate hiking bob carol  /groups  /g hiking hi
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
| offline message (forward secret) | ~80 + message |
| offline message (long-term-key fallback) | ~7.6 K |
| sync filter (1000 packets) | ~2 K |
