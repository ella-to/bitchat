# AGENTS.md

Instructions for coding agents (and people) working with `ella.to/bitchat`.

- **Part 1** is for building an app on bitchat. It is self-contained: copy it
  into your app's own agent instructions.
- **Part 2** is for changing bitchat itself.

More detail: [GUIDE.md](GUIDE.md) (API by example), [docs/PROTOCOL.md](docs/PROTOCOL.md)
(wire format), [examples/](examples) (runnable), mobile:
[Android](platform/android/GUIDE.md), [iOS](platform/ios/GUIDE.md).

---

# Part 1: Building an app on bitchat

bitchat is a mesh messaging library: Bluetooth LE, LAN and internet relays,
with post-quantum end-to-end encryption (ML-KEM-768, ML-DSA-65). The library
moves and protects messages. **Your app owns storage, the UI, and saving the
library's state.** Most mistakes are in that last part.

## The lifecycle (do it in this order)

Runnable version: [examples/18-app-lifecycle](examples/18-app-lifecycle).

```go
id, _ := identity.FromSeed(seedFromSecureStorage)        // 32 bytes; Keychain / Keystore

node, _ := bitchat.New(bitchat.Config{
	Identity:   id,
	Nickname:   "ali",
	Transports: []transport.Transport{bt},
	RejectUnsigned:               true,  // see "Settings"
	RequireOfflineForwardSecrecy: true,
})

node.ImportContacts(contacts)      // BEFORE Start, all four
node.ImportGroups(groups)
node.ImportReplayState(replay)
node.ImportCarried(carried)

node.Start()
go func() {
	for ev := range node.Events() {                      // ALWAYS drain this channel
		switch e := ev.(type) {
		case bitchat.ContactsChanged:
			save("contacts", node.ExportContacts)        // save NOW
		case bitchat.GroupJoined, bitchat.GroupUpdated, bitchat.GroupRemoved:
			save("groups", node.ExportGroups)
		case bitchat.PrivateMessage:
			store(e.From, e.ID, e.Text)                  // dedupe on (From, ID)
			save("replay", node.ExportReplayState)
		}
	}
}()

// app goes to the background, or exits:
saveAll()                // contacts, groups, replay, carried
node.Close()             // on exit only
```

## State you must persist

| Export | Secret? | Save when | If you lose it |
|---|---|---|---|
| identity seed (32 B) | **yes** | once | you are a new person; all contacts must re-pair |
| `ExportContacts` | **yes** | on `ContactsChanged`, and on background | offline messages sent to you under the lost keys are unreadable; privacy-mode contacts stop recognising you until the next live session |
| `ExportGroups` | **yes** | on `GroupJoined` / `GroupUpdated` / `GroupRemoved` | you drop out of your groups until re-invited |
| `ExportReplayState` | no | after deliveries, and on background | a recorded offline message can be shown again after a restart |
| `ExportCarried` | no (reveals who talks to whom) | on background | messages you carried for others are lost |

Encrypt the secret ones at rest. Write to a temp file, then rename. Never log them.

## Settings for a messaging app

```go
RejectUnsigned: true               // otherwise anyone can write a public/channel/group
                                   // message under any name (it arrives with Verified == false).
                                   // Drops broadcasts from privacy-mode peers (they never sign).
RequireOfflineForwardSecrecy: true // offline messages only under hourly-ratcheting keys.
                                   // A peer you never had a live session with then gets nothing
                                   // while offline (you get SendFailed) instead of an envelope
                                   // readable by whoever steals their key later.
Privacy: true                      // optional: rotating addresses. Such a node only talks to
                                   // contacts; add contacts with invites.
```

## Contacts: never trust the 8-byte ID

`PeerID` (8 bytes) is an address for routing. The identity is the
**fingerprint** (32 bytes, 64 hex). Store contacts by fingerprint.

```go
invite, _ := alice.CreateInvite(0)          // 65 bytes -> QR code; one use, 24 h
id, _ := bob.AcceptInvite(invite)           // best: pins the fingerprint, pairs automatically

id, _ := node.PinFingerprint(fp64hex)       // or: fingerprint exchanged out of band
id, _ := node.AddPeer(publicIdentity, "bob") // or: full public keys
```

- Do: show `SessionEstablished.Fingerprint` so users can compare it.
- Do not: let users add a contact by typing or scanning only the 16-hex peer ID.
- Do not: run one identity seed on two devices at once.

## Messages

```go
id, _ := node.SendPrivate(peer, text)        // E2E; queues and handshakes if needed
node.SendPrivateID(peer, id, text)           // resend with the SAME id if no Delivered came
```

- Delivery is not guaranteed. Wait for `Delivered{MessageID}`; resend with the same ID. Receivers drop the duplicate and acknowledge again.
- "Sent" in your UI is the `Sent` event, not the return of `SendPrivate`: without a link, the message waits here.
- If a message must arrive whatever it costs, set `Routes{Mode: RouteEverywhere}`; if the user prefers some ways, `RouteInOrder`.
- `PrivateMessage.ViaCourier == true`: it was sent while you were offline.
- Events arrive in **arrival order, not send order**. Sort each conversation by `Timestamp` (the sender's clock, authenticated), then by arrival. A courier message can arrive hours late with an old timestamp: insert it where it belongs.
- Dedupe in your database: private on `(From, ID)`, group on `(GroupID, From, ID)`, public and channel on `ID` (the same on every device).
- `Verified == false` means "nobody proved who wrote this". Show it as such, or set `RejectUnsigned`.
- `PeerInfo.Anonymous == true`: a privacy-mode peer you cannot identify. It does not answer strangers; pair with an invite.
- `SendFailed`: no session and no way to leave it with a courier. Tell the user.

## Files

- `SendPrivateFileID` to an online peer sends in parts: watch `TransferProgress` (both sides), and `Delivered` at the end. Asking again for a file that is under way is harmless. Do not change `data` before `Delivered`. `CancelTransfer` stops one.
- `SendPrivateFileOf` takes a `protocol.File` with `Meta`, up to 1 KB of the app's own (dimensions, a tiny preview): the receiver has it with the first `TransferProgress`, before the content. `ArrivingFile` returns what has arrived so far from the start, for showing a picture while it comes.
- Transfers live in memory. After a restart send the file again under the same ID: the receiver keeps unfinished files 10 minutes and only takes what it lacks.
- `Probe(peer)` while the user looks at a chat (every few seconds at most) gives `QualityChanged` with the response time and rate.
- Shrink photos first. Phones do 10–100 KB/s over Bluetooth.

## Things that bite

- **Import before Start.** Importing later races with incoming traffic.
- **Drain `Events()`.** The queue holds 10,000 events, then drops the oldest.
- **Clocks.** Packets more than 10 minutes in the future or 30 minutes old are dropped; offline keys ratchet by the hour. Devices need roughly correct time.
- **All clients must run the same protocol revision.** These changed the wire format: authenticated timestamps (private and group messages), privacy presence tags, forward-secret offline envelopes. Old and new builds cannot read each other's private messages. Ship updates together.
- **Relays and couriers are untrusted by design.** They see addresses and timing, never private content. Do not add "trusted relay" shortcuts.
- **Group creator owns the group.** Only the creator can add or remove members; removing someone rotates the key.
- **Bandwidth.** A signed public message is about 3.4 KB, an announce about 6.5 KB, a handshake about 17.5 KB. Bluetooth carries tens of KB per second at best. Do not send presence, typing indicators or large files over the mesh casually.

## What is not protected

- Metadata: relays and radio neighbours see who talks to whom (addresses) and when. Privacy mode hides the identity, not the traffic pattern.
- Offline messages are forward-secret after 26 hours, not immediately; the first offline message to someone you never met live is not forward-secret unless you set `RequireOfflineForwardSecrecy`.
- A hostile relay can drop or delay messages.
- This protocol has had no independent audit.

## Mobile (gomobile) names

| Go | Kotlin / Swift (`mobile` package) |
|---|---|
| `bitchat.New(Config{...})` | `Mobile.newNodeWithOptions(seed, Options)` / `MobileNewNodeWithOptions` |
| `Config.RejectUnsigned`, `RequireOfflineForwardSecrecy`, `Privacy`, `PrivacyAnswerStrangers` | same-named `Options` fields |
| `ContactsChanged` event | `node.setStateListener(StateListener)` -> `onContactsChanged()`, set before `start` |
| `Export/ImportContacts`, `Groups`, `ReplayState` | `exportContacts()`, `importContacts(bytes)`, ... |
| `CreateInvite`, `AcceptInvite`, `PinFingerprint` | `createInvite(ttlSeconds)`, `acceptInvite(bytes)`, `pinFingerprint(hex)` |
| `SendPrivateID(peer, id, text)` | `resendPrivate(peerID, messageID, text)` |
| (Swift only) all of the above with less code | [`BitchatMesh.swift`](platform/ios/BitchatMesh.swift): `start(seed:options:restoring:)`, `onStateChanged`, `exportState()` |

Not in the mobile API yet: `AddPeer`, `ExportCarried`, `SetTTL`, `SyncNow`, group files.

---

# Part 2: Working on bitchat itself

```sh
go vet ./... && go test -race ./...     # ~2 minutes; must pass before every commit
make cross                              # every platform still builds (no cgo except darwin BLE)
```

## Rules

1. **Security bug: write the failing test first.** Reproduce the attack in a test (`security_test.go`, `privacy_security_test.go`, `offline_test.go` show how), watch it fail, then fix.
2. **Check the exit status of tests**, not a grep of the output.
3. **A wire change updates `docs/PROTOCOL.md` in the same commit series** and is called out as breaking.
4. **Small commits**, one fix or feature each; every commit must build.
5. **Docs are code-first**: a snippet beats a paragraph. New public API gets a `GUIDE.md` entry and, if it is a feature, an example under `examples/`.
6. **Pure Go.** cgo only in `transport/ble/*_darwin.*`.
7. **Mobile API**: only gomobile types (string, []byte, bool, int, float64, interfaces). Add new callbacks as a *separate* interface (like `StateListener`); adding a method to `Listener` breaks every app.

## Invariants: do not weaken these

Each one closed a real hole. A test guards each.

| Invariant | Where |
|---|---|
| A handshake addressed to an identity ID is only accepted from that identity; only an address seen as anonymous presence may be bound by the initiator | `authenticateLocked` (sessions.go) |
| Keys behind a known peer ID never change; a pinned fingerprint must match | `keyConflictLocked` (known.go) |
| Only a group's creator changes it; a roster for an existing group ID with another creator is rejected | `handleGroupKey` (groups.go) |
| Packet timestamps are in the associated data of session, group and offline ciphertexts | `associatedData`, `groupADFor`, `sealedAD` |
| Dedup/replay IDs are recorded only **after** the signature or AEAD verified | `firstContent`, `handleSealed`, `handleDeposit` |
| Unsigned presence (AnnounceV2) never modifies a peer whose keys we hold | `handleAnnounceV2` (privacy.go) |
| A leave counts only if fresh and newer than the peer's last announce; `Close` stops announcing first | `handleLeave`, `Node.leaving` |
| Privacy mode: answer message 1 only with a valid contact proof; never initiate to an unrecognised address; ignore session traffic to the permanent ID | sessions.go, `sessionTrafficForMe` |
| Payloads that install keys come only from a live session, never from an envelope | `handleNoisePayload` |
| A responder sends its keys only after decrypting something in the session; offline keys are re-sent until acknowledged | `sessionKeyUpkeepLocked` (offline.go) |
| Offline chains only move forward and erase old steps; export never writes keys that should be gone | `advanceOfflineLocked` |
| A packet that arrives before its session or group key is held, not dropped; the stores are bounded, and a held packet gets no trust until it decrypts | `holdEarlyLocked` (sessions.go), `holdGroupLocked` (groups.go) |

## Not verified yet

- The Kotlin driver and Kotlin guide snippets have never been compiled.
- Nothing has run on two real Bluetooth devices.
- No independent cryptographic audit.
