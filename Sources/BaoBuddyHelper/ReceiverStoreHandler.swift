#if os(macOS)
import BaoBuddyCore
import Foundation

/// What the receiver's store command needs from the Mac's local grant store.
/// `MacKeychainGrantStore` is the real one; tests use fakes.
protocol ReceiverGrantStore: MacGrantStore {
    func readGrant() throws -> String?
    func artifactNames() throws -> [String]
    func deleteRevokedGrant(matching token: String) throws
}

extension MacKeychainGrantStore: ReceiverGrantStore {}

/// Limits and version shared by the store service and the `receiver-store` client.
enum ReceiverStoreWire {
    static let version = 1
    /// Largest request or response, in bytes, before the newline.
    static let maxMessageBytes = 512 * 1024
    static let maxArtifacts = 256
    static let maxTokenBytes = 4096
}

/// Something worth telling the rest of the app about, after the store changed.
enum ReceiverStoreEvent: Sendable {
    case stored(profile: BaoProfile, token: String)
    case removed(profile: BaoProfile)
}

struct ReceiverStoreError: Error, Equatable {
    /// One line, never containing a token or artifact content.
    let message: String
}

private struct StoreArtifact: Decodable {
    let name: String?
    let content: String?
    let expiresAt: Int64?

    enum CodingKeys: String, CodingKey {
        case name, content
        case expiresAt = "expires_at"
    }
}

private struct StoreRequest: Decodable {
    let version: Int?
    let op: String?
    let profile: String?
    let token: String?
    let artifacts: [StoreArtifact]?
}

/// Decodes one store request from the receiver, runs it against the profile's grant store and
/// encodes the answer. It does no I/O of its own beyond the store it is given, so tests drive it
/// directly. Errors it reports never include the token or any credential content.
struct ReceiverStoreHandler: Sendable {
    /// Finds the saved profile with this exact id.
    var profile: @Sendable (String) -> BaoProfile?
    var store: @Sendable (BaoProfile) -> any ReceiverGrantStore
    var didChange: @Sendable (ReceiverStoreEvent) -> Void = { _ in }

    /// Returns the response object as JSON, without a trailing newline.
    func handle(_ requestData: Data) -> Data {
        do {
            return try Self.encode(["ok": true, "result": try perform(requestData)])
        } catch let failure as ReceiverStoreError {
            return Self.errorResponse(failure.message)
        } catch {
            return Self.errorResponse("The request failed.")
        }
    }

    static func errorResponse(_ message: String) -> Data {
        let line = message.unicodeScalars
            .map { CharacterSet.controlCharacters.contains($0) ? " " : String($0) }
            .joined()
        let data = try? encode(["ok": false, "error": String(line.prefix(300))])
        return data ?? Data(#"{"error":"The request failed.","ok":false}"#.utf8)
    }

    private static func encode(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func perform(_ requestData: Data) throws -> [String: Any] {
        guard requestData.count <= ReceiverStoreWire.maxMessageBytes else {
            throw ReceiverStoreError(message: "The request is too large.")
        }
        let request: StoreRequest
        do {
            request = try JSONDecoder().decode(StoreRequest.self, from: requestData)
        } catch {
            throw ReceiverStoreError(message: "The request isn't a valid store request.")
        }
        guard request.version == ReceiverStoreWire.version else {
            throw ReceiverStoreError(message: "Unsupported store protocol version.")
        }
        guard let profileID = request.profile, !profileID.isEmpty,
              let profile = profile(profileID) else {
            throw ReceiverStoreError(message: "No saved profile has that id on this Mac.")
        }
        guard !profile.isDemoProfile else {
            throw ReceiverStoreError(message: "The demo profile can't receive grants.")
        }
        let store = store(profile)
        switch request.op {
        case "put":
            return try put(request, profile: profile, store: store)
        case "get":
            return try get(store: store)
        case "delete":
            return try delete(request, profile: profile, store: store)
        default:
            throw ReceiverStoreError(message: "Unknown store operation.")
        }
    }

    private func put(_ request: StoreRequest, profile: BaoProfile, store: any ReceiverGrantStore) throws -> [String: Any] {
        let token = try Self.validToken(request.token)
        let artifacts = try Self.validArtifacts(request.artifacts ?? [])
        let previous: String?
        do {
            previous = try store.replaceGrant(token, artifacts: artifacts)
        } catch {
            throw Self.storeFailure(error)
        }
        didChange(.stored(profile: profile, token: token))
        return ["previous_token": previous ?? ""]
    }

    private func get(store: any ReceiverGrantStore) throws -> [String: Any] {
        do {
            guard let token = try store.readGrant(), !token.isEmpty else {
                return ["token": "", "artifacts": [String]()]
            }
            return ["token": token, "artifacts": try store.artifactNames()]
        } catch {
            throw Self.storeFailure(error)
        }
    }

    private func delete(_ request: StoreRequest, profile: BaoProfile, store: any ReceiverGrantStore) throws -> [String: Any] {
        let token = try Self.validToken(request.token)
        do {
            try store.deleteRevokedGrant(matching: token)
        } catch {
            throw Self.storeFailure(error)
        }
        didChange(.removed(profile: profile))
        return [:]
    }

    private static func validToken(_ token: String?) throws -> String {
        guard let token, !token.isEmpty, token.utf8.count <= ReceiverStoreWire.maxTokenBytes,
              token.unicodeScalars.allSatisfy({
                  !CharacterSet.whitespacesAndNewlines.contains($0) && !CharacterSet.controlCharacters.contains($0)
              }) else {
            throw ReceiverStoreError(message: "The request has no usable token.")
        }
        return token
    }

    private static func validArtifacts(_ items: [StoreArtifact]) throws -> [MintedExtensionArtifact] {
        guard items.count <= ReceiverStoreWire.maxArtifacts else {
            throw ReceiverStoreError(message: "The request has too many credentials.")
        }
        var seen = Set<String>()
        var result: [MintedExtensionArtifact] = []
        for item in items {
            guard let name = item.name, !name.isEmpty, name.utf8.count <= 256, let content = item.content,
                  let expiresAt = item.expiresAt, expiresAt >= 0, seen.insert(name).inserted else {
                throw ReceiverStoreError(message: "A credential in the request is malformed or repeated.")
            }
            // The receiver sends each credential's expiry, never later than the token's. 0 means none.
            result.append(MintedExtensionArtifact(name: name, content: content, expiresAt: expiresAt == 0 ? nil : expiresAt))
        }
        return result
    }

    /// Keychain failures carry only an OSStatus. Anything else could echo what we were storing,
    /// so it is replaced by a fixed message.
    private static func storeFailure(_ error: Error) -> ReceiverStoreError {
        if let keychain = error as? MacKeychainError, let text = keychain.errorDescription {
            return ReceiverStoreError(message: text)
        }
        return ReceiverStoreError(message: "The Mac's grant store failed.")
    }
}
#endif
