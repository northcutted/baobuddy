import CryptoKit
import Foundation

/// Signed by the Agency gateway only after OpenBao accepted revoke-self.
/// SSH transports the proof. Its host key alone cannot attest to revocation.
public struct AgencyReceipts: Sendable {
    private struct Receipt: Decodable {
        let id: String
        let signature: String
    }

    private struct Batch: Decodable {
        let version: Int
        let key: String
        let receipts: [Receipt]
    }

    public let key: String
    private let ids: Set<String>

    private static func bytes(_ hex: String, count: Int) -> Data? {
        guard hex.utf8.count == 2 * count,
              hex.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        var data = Data(capacity: count)
        var index = hex.startIndex
        while index < hex.endIndex {
            let end = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<end], radix: 16) else { return nil }
            data.append(byte)
            index = end
        }
        return data
    }

    public static func isKey(_ value: String) -> Bool {
        bytes(value, count: 32) != nil
    }

    public init?(response: String, trustedKey: String) {
        guard response.utf8.count <= 65536,
              let payload = try? JSONDecoder().decode(Batch.self, from: Data(response.utf8)),
              payload.version == 1, payload.key == trustedKey, payload.receipts.count <= 128,
              let raw = Self.bytes(trustedKey, count: 32),
              let verifier = try? Curve25519.Signing.PublicKey(rawRepresentation: raw) else { return nil }
        var verified = Set<String>()
        for receipt in payload.receipts {
            guard Self.bytes(receipt.id, count: 32) != nil,
                  let signature = Self.bytes(receipt.signature, count: 64),
                  verifier.isValidSignature(signature, for: Data("agency:openbao-revoked:v1:\(receipt.id)".utf8)),
                  verified.insert(receipt.id).inserted else { return nil }
        }
        key = trustedKey
        ids = verified
    }

    func confirms(_ accessor: String) -> Bool {
        guard !accessor.isEmpty else { return false }
        let hash = SHA256.hash(data: Data("agency:accessor:v1:\(accessor)".utf8))
        return ids.contains(hash.map { String(format: "%02x", $0) }.joined())
    }
}
