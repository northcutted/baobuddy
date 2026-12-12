import Foundation

/// Separate from shared-target accessors. A phone can revoke the exact grant even when the Mac is asleep.
public struct AgentDeviceStore: Sendable {
    public struct Receipt: Codable, Sendable, Identifiable, Equatable {
        public var id: UUID { task.id }
        public let task: AgentTask
        public let localProfileID: String
        public let pairing: AgentPairing
        public let accessor: String
        public let expires: Date
    }

    public struct SavedPair: Codable, Sendable, Equatable, Identifiable {
        public var id: UUID { pairing.id }
        public let localProfileID: String
        public let pairing: AgentPairing
    }

    private struct Content: Codable {
        var pairs: [SavedPair] = []
        var receipts: [Receipt] = []
    }

    private let url: URL
    private static let lock = NSLock()

    public init(url: URL? = nil) {
        self.url = url ?? FileProfileStore().url.deletingLastPathComponent().appendingPathComponent("paired-macs.json")
    }

    private func load() throws -> Content {
        guard FileManager.default.fileExists(atPath: url.path) else { return Content() }
        let state = try JSONDecoder().decode(Content.self, from: Data(contentsOf: url))
        guard Set(state.receipts.map(\.id)).count == state.receipts.count,
              Set(state.pairs.map(\.id)).count == state.pairs.count else { throw AgentTaskError.mismatch }
        return state
    }

    private func edit(_ body: (inout Content) throws -> Void) throws {
        try Self.lock.withLock {
            var state = try load()
            state.receipts.removeAll { $0.expires <= Date() }
            try body(&state)
            try PrivateFile.write(try JSONEncoder().encode(state), to: url, completeProtection: true)
        }
    }

    public func pairs(for profile: BaoProfile) throws -> [SavedPair] {
        try Self.lock.withLock {
            try load().pairs.filter { $0.localProfileID == profile.id && $0.pairing.issuer == profile.openbao.issuerBindingKey }
        }
    }

    public func receipts(for profile: BaoProfile) throws -> [Receipt] {
        try Self.lock.withLock {
            try load().receipts.filter { $0.localProfileID == profile.id && $0.pairing.issuer == profile.openbao.issuerBindingKey &&
                $0.expires > Date() }
        }
    }

    public func remember(_ pair: AgentPairing, for profile: BaoProfile) throws {
        guard pair.issuer == profile.openbao.issuerBindingKey else { throw AgentTaskError.mismatch }
        try edit { content in
            content.pairs.removeAll { $0.localProfileID == profile.id && $0.pairing.target.canonicalScopeKey == pair.target.canonicalScopeKey }
            content.pairs.append(SavedPair(localProfileID: profile.id, pairing: pair))
        }
    }

    public func forget(_ pair: AgentPairing) throws {
        try edit { $0.pairs.removeAll { $0.id == pair.id } }
    }

    public func record(_ task: AgentTask, profile: BaoProfile, pair: AgentPairing, accessor: String, expires: Date) throws {
        guard !accessor.isEmpty, task.issuer == pair.issuer, task.profileID == pair.profileID,
              pair.issuer == profile.openbao.issuerBindingKey, expires > Date() else { throw AgentTaskError.mismatch }
        try edit { content in
            guard content.pairs.contains(where: { $0.localProfileID == profile.id && $0.pairing == pair }),
                  !content.receipts.contains(where: { $0.id == task.id }) else { throw AgentTaskError.mismatch }
            content.receipts.append(Receipt(task: task, localProfileID: profile.id, pairing: pair, accessor: accessor, expires: expires))
        }
    }

    public func remove(id: UUID, accessor: String) throws {
        try edit { $0.receipts.removeAll { $0.id == id && $0.accessor == accessor } }
    }
}
