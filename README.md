# bitchat-pq (Go)

A portable Go implementation of the [bitchat](https://github.com/permissionlesstech/bitchat)
Bluetooth mesh protocol using **post-quantum cryptography**:

| Purpose                    | Algorithm      | Standard |
|----------------------------|----------------|----------|
| Key exchange / encryption  | **ML-KEM-768** | FIPS 203 |
| Digital signatures         | **ML-DSA-65**  | FIPS 204 |

The crypto is the Go standard library (`crypto/mlkem`, `crypto/mldsa`, Go ≥ 1.26)
plus `x/crypto/chacha20poly1305`. All of it is pure Go, with no cgo.
The full wire spec is in [docs/PROTOCOL.md](docs/PROTOCOL.md).

**Building an app?** [AGENTS.md](AGENTS.md): lifecycle, what to persist, settings, pitfalls
(written for coding agents and people alike).

**Start here:** [GUIDE.md](GUIDE.md) (Go) · [Android guide](platform/android/GUIDE.md) ·
[iOS / macOS guide](platform/ios/GUIDE.md) · [examples/](examples) (18 runnable programs)

## Features

| | |
|---|---|
| Mesh | BLE flooding with TTL, dedup, fragmentation, **source routing**, **gossip sync** for late joiners |
| Messaging | public, private (E2E), files, receipts, opaque app data |
| Sessions | pqXX handshake (ML-KEM-768 + ML-DSA-65), **key ratcheting** every 10 min, fresh handshake daily |
| Offline | **store-and-forward couriers**; **forward secret** after a live session (hourly key ratchet, 26 h window) |
| Groups | **private groups** with creator-managed rosters and key rotation |
| Channels | **named and geohash location channels** |
| Voice | **push-to-talk** bursts (codec-agnostic, one signature per burst) |
| Privacy | **rotating peer IDs**: identity never on air; only contacts get an answer; new contacts pair with **invites** |
| Internet | **public relays** over WebSocket bridge meshes worldwide ([cmd/bitchat-relay](cmd/bitchat-relay)); **transparent** relays spend no hops |
| Reach | **configurable hop limit** (1–255, `Config.TTL` / `SetTTL`), honoured by flooding *and* gossip sync |
| Contacts | **pinned identities** (`AddPeer`): verified out of band, impostor keys rejected, messages held until keys are known |
| Carry | couriers' envelopes and gossip items **survive restarts** (`ExportCarried` / `ImportCarried`) |

> Not wire-compatible with classic bitchat. ML-DSA-65 signatures are 3309 bytes,
> and bitchat's signature slot holds 64. This implementation uses protocol
> version 3 and its own GATT UUIDs, so the two meshes never connect.

## Architecture

```
            ┌──────────────────────────────────────────────────────────┐
  your app  │  bitchat.Node  (Go API)      mobile.Node (gomobile API)  │
            ├──────────────────────────────────────────────────────────┤
  mesh      │  flooding + source routing · dedup · fragments · sync    │  pure Go
            │  sessions · couriers · groups · channels · voice · privacy│
            ├──────────────────────────────────────────────────────────┤
  crypto    │  identity (ML-DSA-65 + ML-KEM-768)  noise (pqXX, AEAD)   │  pure Go
            ├──────────────────────────────────────────────────────────┤
  transport │  ble · ws (internet relays) · udp (LAN) · memory (tests) │  pure Go
            ├──────────────────────────────────────────────────────────┤
  BLE radio │  ble.Driver: Start / Write(link, chunk) / Stop           │
            │   Linux    BlueZ D-Bus (tinygo.org/x/bluetooth)          │  pure Go
            │   Windows  WinRT       (tinygo.org/x/bluetooth)          │  pure Go
            │   macOS+iOS CoreBluetooth, Objective-C                   │  cgo (1 .m file)
            │   Android  Kotlin BitchatBleDriver via gomobile          │  Kotlin
            └──────────────────────────────────────────────────────────┘
```

The only cgo is the CoreBluetooth driver on Apple platforms, which has no
usable pure-Go peripheral API. Platform drivers only move opaque chunks.
Chunking, reassembly, routing, and crypto are shared Go code, so every
platform behaves the same.

## Go usage

```go
id, _ := identity.LoadOrCreate("bitchat.id")          // 32-byte seed on disk
bt, _ := ble.New(ble.Config{})                        // platform BLE driver
node, _ := bitchat.New(bitchat.Config{
    Identity:   id,
    Nickname:   "ali",
    Transports: []transport.Transport{bt},
})
node.Start()
defer node.Close()

go func() {
    for ev := range node.Events() {
        switch e := ev.(type) {
        case bitchat.PeerJoined:     fmt.Println("joined", e.Peer.Nickname, e.Peer.ID)
        case bitchat.PublicMessage:  fmt.Println(e.Nickname+":", e.Text, "verified:", e.Verified)
        case bitchat.PrivateMessage: fmt.Println("[private]", e.Nickname+":", e.Text)
        case bitchat.Delivered:      fmt.Println("delivered", e.MessageID)
        }
    }
}()

node.SendPublic("hello mesh")
msgID, _ := node.SendPrivate(peerID, "hello, post-quantum")   // handshakes automatically
```

Other calls: `SendPublicFile`, `SendPrivateFile`, `SendData` (opaque encrypted
bytes), `SendReadReceipt`, `Connect`, `Peers`, `SetNickname`, `Fingerprint`,
`CreateGroup`/`SendGroup`/`SendGroupFile`, `JoinChannel`/`SendChannel`/`SendChannelFile`,
`StartVoice`, `Stats`, `SetTTL`, `AddPeer`/`PeerIdentity`,
`ExportCarried`/`ImportCarried`, and `Send*ID` variants taking the caller's
message ID (idempotent resends).

## CLI

```sh
go run ./cmd/bitchat -nick ali                                 # Bluetooth LE
go run ./cmd/bitchat -nick ali -ble=false -lan                 # LAN multicast
go run ./cmd/bitchat -nick ali -relay wss://relay.example/ws   # + internet relay
go run ./cmd/bitchat -nick ali -privacy                        # rotating addresses
```

Type to broadcast. Commands: `/msg <peer> <text>`, `/peers`, `/connect <peer>`,
`/join <chan>`, `/geo <lat> <lon>`, `/c <chan> <text>`, `/gcreate <name> <peers…>`,
`/groups`, `/g <group> <text>`, `/nick <name>`, `/whoami`, `/quit`.

## Host a public relay

A relay is an always-on node that clients reach over WebSocket. It joins
separate BLE meshes into one, and it stores messages for offline peers
(courier). It needs no trust: private traffic is end-to-end encrypted and
public traffic is signed.

```sh
go run ./cmd/bitchat-relay -listen :8080                          # ws://host:8080/ws
go run ./cmd/bitchat-relay -listen :443 -tls-cert c.pem -tls-key k.pem
go run ./cmd/bitchat-relay -listen :8080 -peer wss://other.example/ws   # federate relays

docker build -t bitchat-relay . && docker run -p 8080:8080 -v relay:/data bitchat-relay
curl localhost:8080/stats
```

Behind a TLS reverse proxy, pass `-trust-proxy` so per-IP limits use
`X-Forwarded-For`. Limits: `-max-conns`, `-max-per-ip`, `-rate-frames`, `-rate-bytes`.

## Platforms

| Platform | Build | Notes |
|----------|-------|-------|
| Linux    | `CGO_ENABLED=0 go build ./cmd/bitchat` | BlueZ ≥ 5.48. The user needs access to the BlueZ D-Bus API (usually the `bluetooth` group). |
| Windows  | `GOOS=windows CGO_ENABLED=0 go build ./cmd/bitchat` | Windows 10 1803+ with a BLE adapter that supports the peripheral role. |
| macOS    | `go build ./cmd/bitchat` (needs cgo) | The CLI embeds an `Info.plist`. Grant Bluetooth access to your terminal app in *System Settings → Privacy & Security → Bluetooth*. |
| iOS      | `make xcframework` | Swift wrapper: [platform/ios/BitchatMesh.swift](platform/ios/BitchatMesh.swift). Add `NSBluetoothAlwaysUsageDescription`. |
| Android  | `make aar` | Kotlin driver: [platform/android/BitchatBleDriver.kt](platform/android/BitchatBleDriver.kt). Request BLUETOOTH_SCAN/CONNECT/ADVERTISE at runtime. |

### Mobile API (gomobile)

Install gomobile once:

```sh
go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest
gomobile init
go get golang.org/x/mobile/bind   # gomobile bind needs it in go.mod
```

Kotlin:

```kotlin
val seed = loadSeed() ?: Mobile.newIdentitySeed().also { saveSeed(it) }   // keep in encrypted storage
val node = Mobile.newNode(seed, "ali")
node.useDriver(BitchatBleDriver(applicationContext))
node.start(object : mobile.Listener {
    override fun onPublicMessage(messageID: String, peerID: String, nickname: String, text: String, timestampMs: Long, verified: Boolean) { /* ... */ }
    override fun onPrivateMessage(messageID: String, peerID: String, nickname: String, text: String, timestampMs: Long) { /* ... */ }
    // ... other callbacks
})
node.sendPublic("hello")
```

Swift:

```swift
let mesh = BitchatMesh()
try mesh.start(seed: try BitchatMesh.newSeed(), nickname: "ali")   // persist the seed in the Keychain
mesh.onPublicMessage = { from, nick, text, verified in print(nick, text) }
try mesh.sendPublic("hello")
```

## Bandwidth and post-quantum key sizes

PQ keys and signatures are large, and BLE is slow (tens of KB/s at best):

| item | size |
|------|------|
| signed announce (both public keys + signature) | ~6.5 KB (14 fragments) |
| signature on a public message | +3309 B (disable with `DisableMessageSigning`) |
| full pqXX handshake (4 messages) | ~17.5 KB, once per peer pair |
| private message overhead | 24 B (8 B nonce + 16 B tag) |
| offline message, forward secret (after a live session) | ~80 B + message |
| offline message, long-term-key fallback | ~7.6 KB |
| gossip sync filter (1000 packets) | ~2 KB |
| privacy announce (16 tags) | ~150 B |

Announces default to every 30 s, plus on every new link. Source routing
keeps directed traffic (handshakes, private messages) off unrelated
branches of the mesh.

## Testing

```sh
make test      # go test -race ./...  (multi-hop mesh, fragmentation, PQ sessions, fake BLE radio)
make cross     # build every platform
```

The tests run real multi-hop meshes in-process: a 4-node line, an 8-node ring
with chords, reordering links, a fake BLE radio with 23- and 182-byte MTUs,
forged-signature rejection, routed traffic avoiding off-path nodes, late
joiners catching up via sync, courier delivery after reconnecting, group key
rotation, address rotation, and relays over real WebSockets.

## Layout

```
bitchat (root)     Node: mesh, routing, sessions, events
protocol/          wire format: packets, padding, compression, TLVs, fragments
identity/          ML-DSA-65 + ML-KEM-768 identity, fingerprints, signing
noise/             pqXX handshake + replay-protected transport cipher
transport/         Transport interface
transport/ble/     BLE transport, link chunking, platform drivers
transport/udp/     LAN multicast transport
transport/ws/      WebSocket transport (relay server + client)
transport/memory/  in-process transport for tests and simulations
geohash/           geohash encoding for location channels
mobile/            gomobile API for Android and iOS
platform/android/  Kotlin BLE driver
platform/ios/      Swift wrapper
cmd/bitchat/       terminal client
cmd/bitchat-relay/ public relay and courier server
examples/          runnable examples (most need no hardware)
docs/PROTOCOL.md   wire protocol specification
```

## Not implemented

Nostr bridging from upstream bitchat is left out on purpose: Nostr uses
secp256k1, which is classical crypto. Internet reach comes from the
post-quantum relays above instead.

Courier envelopes can't reach a recipient in privacy mode, because couriers
wait for the recipient's stable-identity announce, which privacy mode never
sends.
