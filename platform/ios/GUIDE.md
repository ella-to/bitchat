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

## 5. SwiftUI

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
            try mesh.start(seed: try SeedStore.load(), nickname: nickname)
            try mesh.useRelay("wss://relay.example/ws")   // optional internet bridge
        } catch {
            lines.append("error: \(error.localizedDescription)")
        }
    }

    func send(_ text: String) { try? mesh.sendPublic(text) }
    func send(_ text: String, to peer: BitchatMesh.Peer) { _ = try? mesh.sendPrivate(to: peer.id, text) }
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

## 6. Channels, groups, voice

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

## 7. The raw API (without the wrapper)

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
| macOS CLI hears nothing | System Settings → Privacy & Security → Bluetooth → allow your terminal |
