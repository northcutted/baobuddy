#if os(macOS)
import CryptoKit
import Foundation
import NIOSSH
import Security

/// The key this Mac's built-in SSH listener proves itself with.
///
/// A final class for the same reason as `SSHClientIdentity`: apps that link this module don't
/// link NIO themselves.
public final class SSHHostKey: Sendable {
    let nioKey: NIOSSHPrivateKey
    /// True for a non-exportable P-256 key in the Secure Enclave; false for a software Ed25519 key.
    public let isHardwareBacked: Bool

    init(nioKey: NIOSSHPrivateKey, isHardwareBacked: Bool) {
        self.nioKey = nioKey
        self.isHardwareBacked = isHardwareBacked
    }

    public static func ed25519(_ key: Curve25519.Signing.PrivateKey) -> SSHHostKey {
        SSHHostKey(nioKey: NIOSSHPrivateKey(ed25519Key: key), isHardwareBacked: false)
    }

    /// `<type> <base64>` with no comment: the line to pin on the client.
    public var openSSHPublicKey: String {
        String(openSSHPublicKey: nioKey.publicKey)
    }
}

/// Where `SSHHostKeyStore` keeps key data, so tests can avoid the real Keychain.
public protocol SSHKeyItemStore: Sendable {
    func load(account: String) throws -> Data?
    func save(account: String, data: Data) throws
}

/// Generic password items in the login Keychain, under one service.
public struct KeychainKeyItemStore: SSHKeyItemStore {
    public let service: String

    public init(service: String) {
        self.service = service
    }

    private func baseQuery(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }

    public func load(account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw SSHKeyStoreError.keychainError(status)
        }
        return data
    }

    public func save(account: String, data: Data) throws {
        let match = baseQuery(account: account)
        let status = SecItemUpdate(match as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return }
        if status != errSecItemNotFound { throw SSHKeyStoreError.keychainError(status) }
        var add = match
        add[kSecValueData as String] = data
        // The listener must answer while the screen is locked, so the key is usable after the
        // first unlock. It never leaves this Mac.
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else { throw SSHKeyStoreError.keychainError(addStatus) }
    }
}

/// Keeps the built-in listener's host key: an ECDSA P-256 key made in the Secure Enclave, with a
/// software Ed25519 key as the fallback where there is no Secure Enclave (virtual machines, CI).
/// Both live in the login Keychain under `SSHKeyStore`'s service.
public struct SSHHostKeyStore: Sendable {
    public static let defaultService = "com.northcutt.baogrant.ssh"
    public static let secureEnclaveAccount = "ssh-listener-host-p256"
    public static let softwareAccount = "ssh-listener-host-ed25519"

    let items: any SSHKeyItemStore
    let secureEnclaveAvailable: Bool

    public init(
        items: any SSHKeyItemStore = KeychainKeyItemStore(service: SSHHostKeyStore.defaultService),
        secureEnclaveAvailable: Bool = SecureEnclave.isAvailable
    ) {
        self.items = items
        self.secureEnclaveAvailable = secureEnclaveAvailable
    }

    /// The saved host key, or a new one. Returns the key and its OpenSSH public key line.
    public func loadOrCreate() throws -> (key: SSHHostKey, openSSHPublicKey: String) {
        let key = try loadOrCreateKey()
        return (key, key.openSSHPublicKey)
    }

    private func loadOrCreateKey() throws -> SSHHostKey {
        if let blob = try items.load(account: Self.secureEnclaveAccount) {
            do {
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
                return SSHHostKey(nioKey: NIOSSHPrivateKey(secureEnclaveP256Key: key), isHardwareBacked: true)
            } catch {
                throw SSHKeyStoreError.invalidKeyData
            }
        }
        if let raw = try items.load(account: Self.softwareAccount) {
            do {
                return .ed25519(try Curve25519.Signing.PrivateKey(rawRepresentation: raw))
            } catch {
                throw SSHKeyStoreError.invalidKeyData
            }
        }
        if secureEnclaveAvailable, let key = try? makeSecureEnclaveKey() {
            try items.save(account: Self.secureEnclaveAccount, data: key.dataRepresentation)
            return SSHHostKey(nioKey: NIOSSHPrivateKey(secureEnclaveP256Key: key), isHardwareBacked: true)
        }
        let key = Curve25519.Signing.PrivateKey()
        try items.save(account: Self.softwareAccount, data: key.rawRepresentation)
        return .ed25519(key)
    }

    private func makeSecureEnclaveKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [.privateKeyUsage],
            &error
        ) else {
            throw SSHKeyStoreError.accessControl(error?.takeRetainedValue().localizedDescription ?? "unknown")
        }
        return try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
    }
}
#endif
