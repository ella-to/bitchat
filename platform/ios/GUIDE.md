# iOS / macOS guide

The CoreBluetooth driver is compiled into the framework, so Swift only calls `useNativeBLE()`.

## 1. Build the xcframework

```sh
go install golang.org/x/mobile/cmd/gomobile@latest golang.org/x/mobile/cmd/gobind@latest
gomobile init
go get golang.org/x/mobile/bind

make xcframework          # -> bin/Bitchat.xcframework (iOS, simulator, macOS)
```

## 2. Add to Xcode

```
Bitchat.xcframework     -> Frameworks, Libraries…  (Do Not Embed: it is static)
CoreBluetooth.framework -> Frameworks, Libraries…
BitchatMesh.swift       -> copy from this folder
```

## 3. Info.plist

```xml
<key>NSBluetoothAlwaysUsageDescription</key>
<string>Chat with people nearby, no internet needed.</string>

<!-- optional: keep running in the background -->
<key>UIBackgroundModes</key>
<array>
    <string>bluetooth-central</string>
    <string>bluetooth-peripheral</string>
</array>
```

macOS (sandboxed) entitlement:

```xml
<key>com.apple.security.device.bluetooth</key>
<true/>
```

## 4. Keep the identity (Keychain)

```swift
import Security

enum SeedStore {
    static let account = "bitchat-seed"

    static func load() throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let seed = item as? Data {
            return seed
        }
        let seed = try BitchatMesh.newSeed()
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecValueData as String: seed,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        SecItemAdd(add as CFDictionary, nil)
        return seed
    }
}
```

## 5. Save and restore state

The library keeps keys in memory. If the app is killed without saving them,
messages sent to you while it was closed cannot be read. `BitchatMesh` calls
`onStateChanged` whenever something must be saved; also save when going to
the background.

```swift
enum StateStore {
    static var dir: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }

    static func load() -> BitchatMesh.SavedState {
        func read(_ name: String) -> Data? { try? Data(contentsOf: dir.appendingPathComponent(name)) }
        return .init(contacts: read("contacts"), groups: read("groups"), replay: read("replay"))
    }

    static func save(_ state: BitchatMesh.SavedState) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        func write(_ name: String, _ data: Data?) {
            guard let data else { return }
            // contacts and groups hold secret keys: encrypted at rest, atomic write
            try? data.write(to: dir.appendingPathComponent(name), options: [.atomic, .completeFileProtection])
        }
        write("contacts", state.contacts)
        write("groups", state.groups)
        write("replay", state.replay)
    }
}

// in your App / SceneDelegate, when moving to the background:
// StateStore.save(model.mesh.exportState())
```

## 6. Contacts: invites and fingerprints

The 16-character peer ID is an address, not proof of who someone is. Add
contacts with an invite (a QR code) or by full fingerprint.

```swift
func contacts(mesh: BitchatMesh, scanned: Data, theirFingerprint: String) throws {
    let invite = try mesh.createInvite()            // 65 bytes -> show as a QR code (one use, 24 h)
    _ = invite
    let peer = try mesh.acceptInvite(scanned)       // pins their fingerprint; pairs when nearby
    _ = peer
    try mesh.pinFingerprint(theirFingerprint)       // or: 64 hex characters exchanged out of band
}
```

Show `node.fingerprint()` in your UI so two users can compare.

## 7. SwiftUI

```swift
import SwiftUI

@MainActor
final class ChatModel: ObservableObject {
    @Published var lines: [String] = []
    @Published var peers: [BitchatMesh.Peer] = []
    let mesh = BitchatMesh()

    func start(nickname: String) {
        mesh.onPublicMessage = { [weak self] _, nick, text, verified in
            self?.lines.append("<\(nick)>\(verified ? "" : " (unverified)") \(text)")
        }
        mesh.onPrivateMessage = { [weak self] _, nick, text, _ in
            self?.lines.append("[private] <\(nick)> \(text)")
        }
        mesh.onPeersChanged = { [weak self] in
            self?.peers = self?.mesh.peers.filter(\.online) ?? []
        }
        do {
            let options = MobileOptions()
            options.nickname = nickname
            options.rejectUnsigned = true                 // no unsigned messages under someone's name
            options.requireOfflineForwardSecrecy = true   // offline messages only under ratcheting keys
            mesh.onStateChanged = { StateStore.save($0) }  // keys in memory die with the app
            try mesh.start(seed: try SeedStore.load(), options: options, restoring: StateStore.load())
            try mesh.useRelay("wss://relay.example/ws")   // optional internet bridge
        } catch {
            lines.append("error: \(error.localizedDescription)")
        }
    }

    func send(_ text: String) { try? mesh.sendPublic(text) }

    // Delivery is not guaranteed: keep the message until onDelivered, resend under the same ID.
    private var unconfirmed: [String: (peer: String, text: String)] = [:]

    func send(_ text: String, to peer: BitchatMesh.Peer) {
        guard let id = try? mesh.sendPrivate(to: peer.id, text) else { return }
        unconfirmed[id] = (peer.id, text)
        mesh.onDelivered = { [weak self] _, id in self?.unconfirmed[id] = nil }
        mesh.onSendFailed = { [weak self] _, _, reason in self?.lines.append("not sent: \(reason)") }
    }

    func retryUnconfirmed() {                      // e.g. when a peer comes back
        for (id, m) in unconfirmed { try? mesh.resendPrivate(to: m.peer, id: id, m.text) }
    }
}

struct ChatView: View {
    @StateObject private var model = ChatModel()
    @State private var draft = ""

    var body: some View {
        VStack {
            Text("\(model.peers.count) nearby").font(.caption)
            List(model.lines, id: \.self) { Text($0) }
            HStack {
                TextField("message", text: $draft)
                Button("Send") { model.send(draft); draft = "" }
            }.padding()
        }
        .onAppear { model.start(nickname: "ali") }
    }
}
```

## 8. Channels, groups, voice

```swift
func features(mesh: BitchatMesh, bob: String, carol: String, opusFrames: [Data]) throws {
    try mesh.join(channel: "general")
    try mesh.send(channel: "general", "hi all")
    let here = try mesh.joinNearby(lat: 43.65, lon: -79.38, level: 6)   // cell + 8 neighbours
    try mesh.send(channel: here, "coffee?")

    let group = try mesh.createGroup("hiking", members: [bob, carol])
    try mesh.send(group: group, "meet at 7am")

    let voice = try mesh.startVoice(codec: 1)    // public; pass `to:` for private
    for frame in opusFrames { try voice?.write(frame) }
    try voice?.close()
}
```

## 9. The raw API (without the wrapper)

```swift
import Bitchat

var error: NSError?
let opts = MobileOptions()
opts.nickname = "ali"
opts.privacy = false                     // true: rotating addresses
let node = MobileNewNodeWithOptions(seed, opts, &error)!
try node.useNativeBLE()
try node.useRelay("wss://relay.example/ws")
try node.start(listener)                 // listener: NSObject & MobileListenerProtocol

try node.sendPublic("hello")
let id = node.sendPrivate(peerID, text: "hi", error: &error)
try node.sendReadReceipt(peerID, messageID: id)
try node.sendData(peerID, data: Data("ping".utf8))
let json = node.peersJSON()              // [{"id","nickname","fingerprint","online","direct","hasSession","lastSeenMs"}]
node.fingerprint()
try node.stop()
```

## Troubleshooting

| symptom | fix |
|---|---|
| crash on start: "privacy-sensitive data" | add `NSBluetoothAlwaysUsageDescription` |
| nothing found on the simulator | the simulator has no Bluetooth; use a device, or `node.useLAN("")` |
| undefined `CB…` symbols at link time | add `CoreBluetooth.framework` to the target |
| two iPhones in the background don't find each other | iOS limits background advertising; at least one app must be in the foreground |
| messages in the background stop after a while | iOS ended the app for memory. With the background modes above, it starts the app again (without a window) when a neighbour turns up: make and start the node at launch, not when a screen appears. A user who swipes the app away ends that until they open it |
| macOS CLI hears nothing | System Settings → Privacy & Security → Bluetooth → allow your terminal |
