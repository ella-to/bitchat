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

public final class BitchatMesh: NSObject, MobileListenerProtocol {
    public private(set) var node: MobileNode?

    /// Called on the main queue.
    public var onPublicMessage: ((_ from: String, _ nickname: String, _ text: String, _ verified: Bool) -> Void)?
    public var onPrivateMessage: ((_ from: String, _ nickname: String, _ text: String, _ messageID: String) -> Void)?
    public var onPeersChanged: (() -> Void)?

    /// Starts the mesh. `seed` is the 32-byte identity seed; persist it (e.g.
    /// in the Keychain) to keep the same identity across launches.
    public func start(seed: Data, nickname: String) throws {
        var error: NSError?
        guard let node = MobileNewNode(seed, nickname, &error) else {
            throw error ?? NSError(domain: "bitchat", code: -1)
        }
        try node.useNativeBLE()
        try node.start(self)
        self.node = node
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

    public func onDelivered(_ peerID: String?, messageID: String?) {}
    public func onReadReceipt(_ peerID: String?, messageID: String?) {}
    public func onSessionEstablished(_ peerID: String?, fingerprint: String?) {
        DispatchQueue.main.async { self.onPeersChanged?() }
    }
    public func onFile(_ peerID: String?, nickname: String?, fileID: String?, name: String?, mime: String?,
                       data: Data?, isPrivate: Bool) {}
    public func onData(_ peerID: String?, data: Data?) {}
    public func onSendFailed(_ peerID: String?, messageID: String?, reason: String?) {}
    public func onLink(_ transport: String?, link: String?, up: Bool) {}
}
