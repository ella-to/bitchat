# Examples

Every example is a single `main.go`. Run it from the repo root:

```sh
go run ./examples/01-hello-mesh
```

| # | Example | Shows | Hardware |
|---|---------|-------|----------|
| 01 | [hello-mesh](01-hello-mesh) | 3 nodes, public message relayed through a middle node | none |
| 02 | [private-chat](02-private-chat) | PQ session, private message, delivered + read receipts | none |
| 03 | [relay-chain](03-relay-chain) | private message across 5 relays, peer table | none |
| 04 | [file-transfer](04-file-transfer) | 200 KB signed public file, encrypted private file | none |
| 05 | [chat](05-chat) | real chat client in 60 lines | Bluetooth or LAN |
| 06 | [tcp-transport](06-tcp-transport) | write your own `transport.Transport` (TCP) | none |
| 07 | [custom-ble-driver](07-custom-ble-driver) | write your own `ble.Driver` (the Kotlin/ObjC contract) | none |
| 08 | [identity](08-identity) | seeds, fingerprints, ML-DSA signing, ML-KEM encapsulation | none |
| 09 | [simulation](09-simulation) | random lossy mesh, delivery rate | none |
| 10 | [app-data](10-app-data) | your own encrypted protocol on top (JSON request/reply) | none |
| 11 | [groups](11-groups) | private groups, member removal rotates the key | none |
| 12 | [geohash-channels](12-geohash-channels) | `#general` and location channels around a position | none |
| 13 | [offline-courier](13-offline-courier) | message an offline peer, courier delivers later | none |
| 14 | [voice](14-voice) | push-to-talk burst with a single signature | none |
| 15 | [privacy](15-privacy) | rotating addresses; friends recognise, strangers can't | none |
| 16 | [relay](16-relay) | host a WebSocket relay and connect two nodes through it | none (localhost) |
| 17 | [invite](17-invite) | two privacy-mode nodes pair with a 65-byte invite | none |
| 18 | [app-lifecycle](18-app-lifecycle) | restore, run, save on change; an app restart with a message waiting | none |
