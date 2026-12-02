#if os(macOS)
import BaoBuddyCore
import Foundation

struct ReceiveError: Error, LocalizedError, Equatable {
    let message: String
    var errorDescription: String? { message }
}

/// The receiver's configuration for one profile, built from the saved profile alone.
struct ReceiverConfigPlan: Equatable {
    /// Contents of `receiver.json`.
    var config: Data
    /// Contents of `ca.pem`, when the profile pins a CA.
    var caPEM: Data?
}

enum ReceiverConfig {
    /// A profile id that is safe as a directory name and inside a `command="..."` string.
    static func isSafeProfileID(_ id: String) -> Bool {
        !id.isEmpty && id.utf8.count <= 128 && !id.hasPrefix(".")
            && id.unicodeScalars.allSatisfy { scalar in
                scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "._-".unicodeScalars.contains(scalar))
            }
    }

    /// Builds `receiver.json` for `profile`. `directory` is `<base>/receiver/<profile id>`.
    static func make(profile: BaoProfile, directory: URL, helperExecutable: String) throws -> ReceiverConfigPlan {
        guard !profile.isDemoProfile else {
            throw ReceiveError(message: "The demo profile can't receive grants.")
        }
        guard profile.openbao.mtlsClientIdentity.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ReceiveError(message: "This profile uses an mTLS client identity, and the receiver can't present a client certificate. Use a profile without one.")
        }
        guard isSafeProfileID(profile.id) else {
            throw ReceiveError(message: "This profile's id has characters that can't be used on this path. Re-import the profile.")
        }
        guard profile.openbao.maxHours > 0 else {
            throw ReceiveError(message: "This profile has no maximum grant lifetime.")
        }
        guard helperExecutable.hasPrefix("/") else {
            throw ReceiveError(message: "Couldn't find this program's absolute path.")
        }

        var config: [String: Any] = [
            "openbao_addr": try receiverAddress(profile.openbao.address),
            "state_dir": directory.appendingPathComponent("state", isDirectory: true).path,
            "credential_store_command": [helperExecutable, "receiver-store", "--profile", profile.id],
            "max_ttl_seconds": profile.openbao.maxHours * 3600,
            // Every remote grant the Swift clients mint carries this pair (GrantOrchestrator).
            "required_meta": ["on": "remote"]
        ]
        let namespace = profile.openbao.namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        if !namespace.isEmpty { config["namespace"] = namespace }

        var caData: Data?
        if profile.openbao.isTLSPinned {
            config["ca_cert_path"] = directory.appendingPathComponent("ca.pem").path
            caData = Data((profile.openbao.caPEM.trimmingCharacters(in: .whitespacesAndNewlines) + "\n").utf8)
        }
        let json = try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        return ReceiverConfigPlan(config: json + Data("\n".utf8), caPEM: caData)
    }

    /// The address in the form the receiver accepts: `https://`, or `http://` for loopback only,
    /// with no user information, query or fragment.
    static func receiverAddress(_ address: String) throws -> String {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parts = URLComponents(string: trimmed), let scheme = parts.scheme?.lowercased(),
              let host = parts.host?.lowercased(), !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              !trimmed.contains("#"), !trimmed.hasSuffix("?") else {
            throw ReceiveError(message: "The profile's server address isn't a plain base URL the receiver accepts.")
        }
        let loopback = host == "localhost" || host == "::1" || host == "[::1]" || host.hasPrefix("127.")
        guard scheme == "https" || (scheme == "http" && loopback) else {
            throw ReceiveError(message: "The profile's server address must use https:// (http:// only for loopback).")
        }
        return BaoOpenBaoConfig.normalizeBaseEndpoint(trimmed)
    }
}

/// Writes the receiver's files, only when they changed, with private permissions.
enum ReceiverFiles {
    /// Creates `<base>/receiver/<id>/state` (0700) and writes `receiver.json` and `ca.pem` (0600).
    /// Returns the path of `receiver.json`.
    static func write(_ plan: ReceiverConfigPlan, directory: URL) throws -> String {
        let fm = FileManager.default
        for dir in [directory.deletingLastPathComponent(), directory, directory.appendingPathComponent("state", isDirectory: true)] {
            try ensurePrivateDirectory(dir)
        }
        let configURL = directory.appendingPathComponent("receiver.json")
        try writeIfChanged(plan.config, to: configURL)
        let caURL = directory.appendingPathComponent("ca.pem")
        if let ca = plan.caPEM {
            try writeIfChanged(ca, to: caURL)
        } else if fm.fileExists(atPath: caURL.path) {
            try fm.removeItem(at: caURL)
        }
        return configURL.path
    }

    private static func ensurePrivateDirectory(_ url: URL) throws {
        let fm = FileManager.default
        var info = stat()
        if lstat(url.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFDIR else {
                throw ReceiveError(message: "\(url.path) isn't a directory, so BaoBuddy can't use it.")
            }
        } else {
            try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        if chmod(url.path, 0o700) != 0 {
            throw ReceiveError(message: "Couldn't make \(url.path) private.")
        }
    }

    static func writeIfChanged(_ data: Data, to url: URL) throws {
        var info = stat()
        if lstat(url.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFREG else {
                throw ReceiveError(message: "\(url.path) isn't a regular file, so BaoBuddy won't replace it.")
            }
            if (try? Data(contentsOf: url)) == data {
                if info.st_mode & 0o777 != 0o600 { chmod(url.path, 0o600) }
                return
            }
        }
        try AtomicFile.write(data, to: url, mode: 0o600)
    }
}

/// Writes a file by creating a sibling, syncing it and renaming it over the target.
enum AtomicFile {
    static func write(_ data: Data, to url: URL, mode: mode_t) throws {
        let directory = url.deletingLastPathComponent()
        let temporary = directory.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            try handle.write(contentsOf: data)
            guard fchmod(fd, mode) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            try handle.synchronize()
            try handle.close()
            guard rename(temporary.path, url.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        } catch {
            try? FileManager.default.removeItem(at: temporary)
            throw error
        }
    }
}

/// `bao-buddy receive [--profile <id-or-name>] [status|doctor]`: the SSH forced command. It
/// writes the receiver's configuration and replaces itself with the bundled receiver.
enum ReceiveCommand {
    struct Options: Equatable {
        var profile: String?
        var word: String?
    }

    static let missingReceiverMessage = "This build of BaoBuddy doesn't include the receiver."

    static func parse(_ args: [String]) throws -> Options {
        var options = Options()
        var index = 0
        while index < args.count {
            let arg = args[index]
            if arg == "--profile" {
                guard index + 1 < args.count, !args[index + 1].isEmpty, options.profile == nil else {
                    throw ReceiveError(message: "usage: bao-buddy receive [--profile <id-or-name>] [status|doctor]")
                }
                options.profile = args[index + 1]
                index += 2
                continue
            }
            if arg.hasPrefix("--profile="), options.profile == nil, arg.count > "--profile=".count {
                options.profile = String(arg.dropFirst("--profile=".count))
            } else if arg == "status" || arg == "doctor", options.word == nil {
                options.word = arg
            } else {
                throw ReceiveError(message: "usage: bao-buddy receive [--profile <id-or-name>] [status|doctor]")
            }
            index += 1
        }
        return options
    }

    /// `X.app/Contents/Helpers/baobuddy-receiver` for an app bundle, otherwise the file next to
    /// the executable. Nil when it isn't there or isn't executable.
    static func bundledReceiver(executable: URL) -> URL? {
        let directory = executable.deletingLastPathComponent()
        let candidate: URL
        if RunningExecutable.enclosingApp(of: executable) != nil {
            candidate = directory.deletingLastPathComponent()
                .appendingPathComponent("Helpers", isDirectory: true)
                .appendingPathComponent("baobuddy-receiver")
        } else {
            candidate = directory.appendingPathComponent("baobuddy-receiver")
        }
        var info = stat()
        guard stat(candidate.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              access(candidate.path, X_OK) == 0 else { return nil }
        return candidate
    }

    /// Resolves the profile, writes the receiver's files and returns the argv for the receiver.
    static func prepare(
        options: Options,
        profile: BaoProfile,
        base: URL,
        executable: URL
    ) throws -> (receiver: URL, argv: [String]) {
        let directory = ReceiverPaths.profileDirectory(base: base, profileID: profile.id)
        let plan = try ReceiverConfig.make(profile: profile, directory: directory, helperExecutable: executable.path)
        guard let receiver = bundledReceiver(executable: executable) else {
            throw ReceiveError(message: missingReceiverMessage)
        }
        let configPath = try ReceiverFiles.write(plan, directory: directory)
        var argv = ["baobuddy-receiver", "--config", configPath]
        if let word = options.word { argv.append(word) }
        return (receiver, argv)
    }

    /// Replaces this process with the receiver. Only returns by throwing.
    static func run(options: Options, profile: BaoProfile) throws {
        guard let executable = RunningExecutable.realURL() else {
            throw ReceiveError(message: "Couldn't find this program's path.")
        }
        let (receiver, argv) = try prepare(options: options, profile: profile, base: ReceiverPaths.defaultBase, executable: executable)
        try execReplacing(path: receiver.path, argv: argv)
    }

    private static func execReplacing(path: String, argv: [String]) throws {
        // Don't hand the receiver any descriptor but stdin, stdout and stderr.
        for fd in Int32(3)..<256 { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        var pointers: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) }
        pointers.append(nil)
        execv(path, pointers)
        let code = errno
        for pointer in pointers { free(pointer) }
        throw ReceiveError(message: "Couldn't start the receiver: \(String(cString: strerror(code)))")
    }
}
#endif
