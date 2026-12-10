// BitchatMesh.swift — minimal iOS / macOS integration of the bitchat-pq Go
// core (Bitchat.xcframework, built with
// `gomobile bind -target=ios,iossimulator,macos -o Bitchat.xcframework ella.to/bitchat/mobile`).
//
// On Apple platforms the CoreBluetooth driver is compiled into the
// framework (Objective-C, via cgo), so Swift only needs `useNativeBLE()`.
//
// Info.plist:
//   NSBluetoothAlwaysUsageDescription  = "Chat with people nearby over Bluetooth"
//   UIBackgroundModes                  = [bluetooth-central, bluetooth-peripheral]  (optional)

import Bitchat
import Foundation

public final class BitchatMesh: NSObject, MobileListenerProtocol, MobileStateListenerProtocol {
    public private(set) var node: MobileNode?

    /// What the app must keep between launches. `contacts` and `groups`
    /// hold secret keys: store them in the Keychain or an encrypted file.
    public struct SavedState {
        public var contacts: Data?
        public var groups: Data?
        public var replay: Data?
        public init(contacts: Data? = nil, groups: Data? = nil, replay: Data? = nil) {
            self.contacts = contacts
            self.groups = groups
            self.replay = replay
        }
    }

    /// Called (on a background thread) when state must be saved now: a key
    /// that exists only in memory is lost if the app is killed.
    public var onStateChanged: ((SavedState) -> Void)?

    /// Called on the main queue.
    public var onPublicMessage: ((_ from: String, _ nickname: String, _ text: String, _ verified: Bool) -> Void)?
    public var onPrivateMessage: ((_ from: String, _ nickname: String, _ text: String, _ messageID: String) -> Void)?
    public var onDelivered: ((_ peerID: String, _ messageID: String) -> Void)?
    public var onSendFailed: ((_ peerID: String, _ messageID: String, _ reason: String) -> Void)?
    public var onPeersChanged: (() -> Void)?
    public var onChannelMessage: ((_ channel: String, _ nickname: String, _ text: String) -> Void)?
    public var onGroupMessage: ((_ groupID: String, _ nickname: String, _ text: String) -> Void)?
    public var onVoiceFrame: ((_ burstID: String, _ seq: Int, _ frame: Data) -> Void)?

    /// Starts the mesh. `seed` is the 32-byte identity seed; persist it (e.g.
    /// in the Keychain) to keep the same identity across launches.
    public func start(seed: Data, nickname: String) throws {
        let options = MobileOptions()
        options.nickname = nickname
        try start(seed: seed, options: options, restoring: SavedState())
    }

    /// Starts the mesh with options, restoring state saved by a previous
    /// launch (`exportState()` / `onStateChanged`). Recommended options for a
    /// messaging app: `rejectUnsigned` and `requireOfflineForwardSecrecy`.
    public func start(seed: Data, options: MobileOptions, restoring state: SavedState) throws {
        var error: NSError?
        guard let node = MobileNewNodeWithOptions(seed, options, &error) else {
            throw error ?? NSError(domain: "bitchat", code: -1)
        }
        // Restore before start.
        if let b = state.contacts { try node.importContacts(b) }
        if let b = state.groups { try node.importGroups(b) }
        if let b = state.replay { try node.importReplayState(b) }
        node.setStateListener(self)
        try node.useNativeBLE()
        try node.start(self)
        self.node = node
    }

    /// Everything to persist. Call it when the app goes to the background.
    public func exportState() -> SavedState {
        SavedState(contacts: try? node?.exportContacts(),
                   groups: try? node?.exportGroups(),
                   replay: try? node?.exportReplayState())
    }

    public func onContactsChanged() {
        onStateChanged?(exportState())
    }

    // MARK: - Contacts

    /// A one-time invite (65 bytes) to show as a QR code; valid 24 hours.
    public func createInvite() throws -> Data {
        guard let node else { throw NSError(domain: "bitchat", code: -2) }
        return try node.createInvite(0)
    }

    /// Accepts a scanned invite; pairing completes when the inviter is nearby.
    @discardableResult
    public func acceptInvite(_ invite: Data) throws -> String {
        var error: NSError?
        let id = node?.acceptInvite(invite, error: &error) ?? ""
        if let error { throw error }
        return id
    }

    /// Pins a contact's full fingerprint (64 hex characters) exchanged out of band.
    @discardableResult
    public func pinFingerprint(_ fingerprint: String) throws -> String {
        var error: NSError?
        let id = node?.pinFingerprint(fingerprint, error: &error) ?? ""
        if let error { throw error }
        return id
    }

    /// Connects to an internet relay, e.g. "wss://relay.example/ws".
    public func useRelay(_ url: String) throws {
        try node?.useRelay(url)
    }

    public func join(channel: String) throws { try node?.joinChannel(channel) }

    public func send(channel: String, _ text: String) throws { try node?.sendChannel(channel, text: text) }

    /// Joins the location channel around a position (level 2...7).
    @discardableResult
    public func joinNearby(lat: Double, lon: Double, level: Int = 6) throws -> String {
        var error: NSError?
        let name = node?.joinNearby(lat, lon: lon, level: level, error: &error) ?? ""
        if let error { throw error }
        return name
    }

    @discardableResult
    public func createGroup(_ name: String, members: [String]) throws -> String {
        var error: NSError?
        let id = node?.createGroup(name, members: members.joined(separator: ","), error: &error) ?? ""
        if let error { throw error }
        return id
    }

    @discardableResult
    public func send(group: String, _ text: String) throws -> String {
        var error: NSError?
        let id = node?.sendGroup(group, text: text, error: &error) ?? ""
        if let error { throw error }
        return id
    }

    /// Starts a push-to-talk burst ("" = public). Write encoded frames, then close.
    public func startVoice(to peerID: String = "", codec: Int = 1) throws -> MobileVoice? {
        try node?.startVoice(peerID, codec: codec)
    }

    public func stop() {
        try? node?.stop()
        node = nil
    }

    public static func newSeed() throws -> Data {
        var error: NSError?
        guard let seed = MobileNewIdentitySeed(&error) else {
            throw error ?? NSError(domain: "bitchat", code: -1)
        }
        return seed
    }

    public func sendPublic(_ text: String) throws {
        try node?.sendPublic(text)
    }

    @discardableResult
    public func sendPrivate(to peerID: String, _ text: String) throws -> String {
        var error: NSError?
        let id = node?.sendPrivate(peerID, text: text, error: &error) ?? ""
        if let error { throw error }
        return id
    }

    /// Sends a message again under the ID `sendPrivate` returned (no
    /// delivery confirmation came). The receiver shows it only once.
    public func resendPrivate(to peerID: String, id: String, _ text: String) throws {
        try node?.resendPrivate(peerID, messageID: id, text: text)
    }

    public struct Peer: Decodable {
        public let id: String
        public let nickname: String
        public let fingerprint: String
        public let online: Bool
        public let direct: Bool
        public let hasSession: Bool
    }

    public var peers: [Peer] {
        guard let json = node?.peersJSON().data(using: .utf8) else { return [] }
        return (try? JSONDecoder().decode([Peer].self, from: json)) ?? []
    }

    // MARK: - MobileListenerProtocol (called on a Go background thread)

    public func onPeerJoined(_ peerID: String?, nickname: String?, fingerprint: String?) {
        DispatchQueue.main.async { self.onPeersChanged?() }
    }

    public func onPeerLeft(_ peerID: String?, nickname: String?) {
        DispatchQueue.main.async { self.onPeersChanged?() }
    }

    public func onPublicMessage(_ messageID: String?, peerID: String?, nickname: String?, text: String?,
                                timestampMs: Int64, verified: Bool) {
        DispatchQueue.main.async {
            self.onPublicMessage?(peerID ?? "", nickname ?? "", text ?? "", verified)
        }
    }

    public func onPrivateMessage(_ messageID: String?, peerID: String?, nickname: String?, text: String?,
                                 timestampMs: Int64) {
        DispatchQueue.main.async {
            self.onPrivateMessage?(peerID ?? "", nickname ?? "", text ?? "", messageID ?? "")
        }
    }

    public func onDelivered(_ peerID: String?, messageID: String?) {
        DispatchQueue.main.async { self.onDelivered?(peerID ?? "", messageID ?? "") }
    }
    public func onReadReceipt(_ peerID: String?, messageID: String?) {}
    public func onSessionEstablished(_ peerID: String?, fingerprint: String?) {
        DispatchQueue.main.async { self.onPeersChanged?() }
    }
    public func onFile(_ peerID: String?, nickname: String?, fileID: String?, name: String?, mime: String?,
                       data: Data?, isPrivate: Bool) {}
    public func onData(_ peerID: String?, data: Data?) {}
    public func onSendFailed(_ peerID: String?, messageID: String?, reason: String?) {
        DispatchQueue.main.async { self.onSendFailed?(peerID ?? "", messageID ?? "", reason ?? "") }
    }
    public func onLink(_ transport: String?, link: String?, up: Bool) {}

    public func onChannelMessage(_ channel: String?, messageID: String?, peerID: String?, nickname: String?,
                                 text: String?, timestampMs: Int64, verified: Bool) {
        DispatchQueue.main.async { self.onChannelMessage?(channel ?? "", nickname ?? "", text ?? "") }
    }

    public func onGroupMessage(_ groupID: String?, messageID: String?, peerID: String?, nickname: String?,
                               text: String?, timestampMs: Int64, verified: Bool) {
        DispatchQueue.main.async { self.onGroupMessage?(groupID ?? "", nickname ?? "", text ?? "") }
    }

    public func onGroupEvent(_ groupID: String?, kind: String?, name: String?) {
        onStateChanged?(exportState()) // group keys changed: save
    }

    public func onVoiceFrame(_ burstID: String?, peerID: String?, nickname: String?, seq: Int, index: Int,
                             codec: Int, frame: Data?, isPrivate: Bool) {
        onVoiceFrame?(burstID ?? "", seq, frame ?? Data()) // called off the main thread: feed your jitter buffer
    }

    public func onVoiceEnd(_ burstID: String?, peerID: String?, verified: Bool, isPrivate: Bool) {}
}
