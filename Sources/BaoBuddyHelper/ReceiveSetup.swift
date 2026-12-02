#if os(macOS)
import BaoBuddyCore
import Foundation
import SystemConfiguration

/// A validated SSH public key line from an iPhone or another Mac.
struct SSHPublicKey: Equatable {
    let type: String
    let blob: String
    let comment: String

    static let supportedTypes = ["ecdsa-sha2-nistp256", "ssh-ed25519"]

    /// Accepts exactly one `ecdsa-sha2-nistp256` or `ssh-ed25519` line, with no options prefix,
    /// whose base64 blob decodes to a key of the stated type.
    static func parse(_ raw: String) throws -> SSHPublicKey {
        let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { throw ReceiveError(message: "The key is empty.") }
        guard !line.contains("\n"), !line.contains("\r") else {
            throw ReceiveError(message: "Give exactly one public key line.")
        }
        let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard fields.count >= 2, supportedTypes.contains(fields[0]) else {
            throw ReceiveError(message: "The key must start with ssh-ed25519 or ecdsa-sha2-nistp256, with no options before it.")
        }
        guard let blob = Data(base64Encoded: fields[1]), blobMatches(type: fields[0], blob: blob) else {
            throw ReceiveError(message: "The key isn't a valid \(fields[0]) public key.")
        }
        return SSHPublicKey(
            type: fields[0],
            blob: fields[1],
            comment: sanitizeComment(fields.dropFirst(2).joined(separator: " "))
        )
    }

    /// Keeps `[A-Za-z0-9._@-]`; any other run of characters becomes one `-`.
    static func sanitizeComment(_ comment: String) -> String {
        var result = ""
        var pendingDash = false
        for scalar in comment.unicodeScalars {
            if scalar.isASCII, CharacterSet.alphanumerics.contains(scalar) || "._@-".unicodeScalars.contains(scalar) {
                if pendingDash, !result.isEmpty { result.append("-") }
                pendingDash = false
                result.unicodeScalars.append(scalar)
            } else {
                pendingDash = true
            }
        }
        let trimmed = String(result.prefix(64))
        return trimmed.isEmpty ? "baobuddy" : trimmed
    }

    /// The blob is SSH wire format: length-prefixed strings starting with the key type.
    private static func blobMatches(type: String, blob: Data) -> Bool {
        var strings: [Data] = []
        var offset = 0
        let bytes = [UInt8](blob)
        while offset < bytes.count {
            guard offset + 4 <= bytes.count else { return false }
            let length = bytes[offset..<offset + 4].reduce(0) { ($0 << 8) | Int($1) }
            offset += 4
            guard length >= 0, offset + length <= bytes.count else { return false }
            strings.append(Data(bytes[offset..<offset + length]))
            offset += length
        }
        guard strings.first == Data(type.utf8) else { return false }
        switch type {
        case "ssh-ed25519":
            return strings.count == 2 && strings[1].count == 32
        case "ecdsa-sha2-nistp256":
            return strings.count == 3 && strings[1] == Data("nistp256".utf8)
                && strings[2].count == 65 && strings[2].first == 0x04
        default:
            return false
        }
    }
}

/// Pure text operations on an `authorized_keys` file. Lines this code doesn't touch come back
/// byte for byte.
enum AuthorizedKeys {
    private static let safeCommandCharacters = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/+@:-")
    private static let knownKeyTypes: Set<String> = [
        "ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"
    ]

    /// The options this command writes: the forced command, and `restrict`.
    static func options(executable: String, profileID: String) throws -> String {
        for (label, value) in [("program path", executable), ("profile id", profileID)] {
            let unsafe = Set(value.filter { !safeCommandCharacters.contains($0) })
            guard unsafe.isEmpty, !value.isEmpty else {
                let shown = unsafe.sorted().map { $0 == " " ? "a space" : "'\($0)'" }.joined(separator: ", ")
                throw ReceiveError(
                    message: "The \(label) contains \(shown.isEmpty ? "nothing" : shown), which can't be written safely into authorized_keys. "
                        + "Use a \(label) made only of letters, digits and . _ / + @ : -"
                )
            }
        }
        return "command=\"\(executable) receive --profile \(profileID)\",restrict"
    }

    static func line(for key: SSHPublicKey, options: String) -> String {
        "\(options) \(key.type) \(key.blob) \(key.comment)"
    }

    enum AddOutcome: Equatable {
        case added(String)
        case alreadyAuthorized
        /// The key is already authorized some other way, on this 1-based line.
        case conflict(line: Int)
    }

    static func add(_ key: SSHPublicKey, options: String, to text: String) -> AddOutcome {
        var identical = false
        for (index, raw) in lines(of: text).enumerated() {
            guard let entry = parse(raw), entry.blob == key.blob else { continue }
            if entry.options == options, entry.type == key.type {
                identical = true
            } else {
                return .conflict(line: index + 1)
            }
        }
        if identical { return .alreadyAuthorized }
        let separator = text.isEmpty || text.hasSuffix("\n") ? "" : "\n"
        return .added(text + separator + line(for: key, options: options) + "\n")
    }

    struct RemoveOutcome: Equatable {
        var text: String
        var removed: Int
        /// Lines with the same key that this command didn't write, so it left them.
        var leftAlone: [Int]
    }

    static func remove(_ key: SSHPublicKey, options: String, from text: String) -> RemoveOutcome {
        var kept: [String] = []
        var removed = 0
        var leftAlone: [Int] = []
        for (index, raw) in lines(of: text).enumerated() {
            if let entry = parse(raw), entry.blob == key.blob {
                if entry.options == options, entry.type == key.type {
                    removed += 1
                    continue
                }
                leftAlone.append(index + 1)
            }
            kept.append(raw)
        }
        return RemoveOutcome(text: kept.joined(separator: "\n"), removed: removed, leftAlone: leftAlone)
    }

    private static func lines(of text: String) -> [String] {
        text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    }

    private struct Entry {
        let options: String
        let type: String
        let blob: String
    }

    /// Finds the key type and blob on an authorized_keys line, skipping quoted option values.
    private static func parse(_ rawLine: String) -> Entry? {
        let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : rawLine
        guard !line.trimmingCharacters(in: .whitespaces).hasPrefix("#") else { return nil }
        var tokens: [(text: String, start: String.Index)] = []
        var current = ""
        var start = line.startIndex
        var inQuotes = false
        var escaped = false
        for index in line.indices {
            let character = line[index]
            if !inQuotes, character == " " || character == "\t" {
                if !current.isEmpty { tokens.append((current, start)) }
                current = ""
                continue
            }
            if current.isEmpty { start = index }
            current.append(character)
            if escaped {
                escaped = false
            } else if character == "\\" && inQuotes {
                escaped = true
            } else if character == "\"" {
                inQuotes.toggle()
            }
        }
        if !current.isEmpty { tokens.append((current, start)) }
        guard let typeIndex = tokens.firstIndex(where: { knownKeyTypes.contains($0.text) }),
              typeIndex + 1 < tokens.count else { return nil }
        let options = typeIndex == 0 ? "" : String(line[tokens[0].start..<tokens[typeIndex].start]).trimmingCharacters(in: .whitespaces)
        return Entry(options: options, type: tokens[typeIndex].text, blob: tokens[typeIndex + 1].text)
    }
}

/// Reads and rewrites an `authorized_keys` file safely.
struct AuthorizedKeysFile {
    let url: URL

    /// The file's text, or an empty string when it doesn't exist.
    func read() throws -> String {
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            if errno == ENOENT { return "" }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard (info.st_mode & S_IFMT) != S_IFLNK else {
            throw ReceiveError(message: "\(url.path) is a symbolic link, so BaoBuddy won't change it. Add the line by hand.")
        }
        guard (info.st_mode & S_IFMT) == S_IFREG else {
            throw ReceiveError(message: "\(url.path) isn't a regular file.")
        }
        guard let text = String(data: try Data(contentsOf: url), encoding: .utf8) else {
            throw ReceiveError(message: "\(url.path) isn't valid UTF-8, so BaoBuddy won't rewrite it.")
        }
        return text
    }

    func write(_ text: String) throws {
        let fm = FileManager.default
        let directory = url.deletingLastPathComponent()
        if !fm.fileExists(atPath: directory.path) {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        var info = stat()
        let mode: mode_t = lstat(url.path, &info) == 0 ? info.st_mode & 0o777 : 0o600
        try AtomicFile.write(Data(text.utf8), to: url, mode: mode)
    }
}

/// What `receive-setup` needs from this Mac, so tests can supply their own.
struct ReceiveSetupEnvironment {
    var authorizedKeys: URL
    var executablePath: String
    var computerName: () -> String
    var localHostName: () -> String
    var userName: () -> String
    var hostKeyPath = "/etc/ssh/ssh_host_ed25519_key.pub"
    var remoteLoginAnswers: () -> Bool
    var receiverAvailable: () -> Bool

    static func live(executable: URL) -> ReceiveSetupEnvironment {
        ReceiveSetupEnvironment(
            authorizedKeys: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/authorized_keys"),
            executablePath: executable.path,
            computerName: {
                (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? Host.current().localizedName ?? "This Mac"
            },
            localHostName: {
                let name = (SCDynamicStoreCopyLocalHostName(nil) as String?) ?? ProcessInfo.processInfo.hostName
                return name.hasSuffix(".local") ? name : name + ".local"
            },
            userName: { NSUserName() },
            remoteLoginAnswers: { ReceiveSetup.tcpAnswers(host: "127.0.0.1", port: 22, timeout: 1) },
            receiverAvailable: { ReceiveCommand.bundledReceiver(executable: executable) != nil }
        )
    }
}

enum ReceiveSetup {
    /// Returns what to print.
    static func run(keyLine: String, profile: BaoProfile, remove: Bool, env: ReceiveSetupEnvironment) throws -> String {
        let key = try SSHPublicKey.parse(keyLine)
        let options = try AuthorizedKeys.options(executable: env.executablePath, profileID: profile.id)
        let file = AuthorizedKeysFile(url: env.authorizedKeys)
        let existing = try file.read()

        if remove {
            let outcome = AuthorizedKeys.remove(key, options: options, from: existing)
            var lines: [String] = []
            if outcome.removed > 0 {
                try file.write(outcome.text)
                lines.append("Removed \(outcome.removed == 1 ? "the line" : "\(outcome.removed) lines") for this key from \(env.authorizedKeys.path).")
            } else {
                lines.append("No line written by `receive-setup` for this key and profile was found in \(env.authorizedKeys.path).")
            }
            if !outcome.leftAlone.isEmpty {
                let numbers = outcome.leftAlone.map(String.init).joined(separator: ", ")
                lines.append("Line \(numbers) holds the same key but wasn't written by this command for this profile, so it was left alone. Edit it by hand if you want it gone.")
            }
            return lines.joined(separator: "\n") + "\n"
        }

        // Fail before touching authorized_keys if this profile can't be served.
        _ = try ReceiverConfig.make(
            profile: profile,
            directory: ReceiverPaths.profileDirectory(base: ReceiverPaths.defaultBase, profileID: profile.id),
            helperExecutable: env.executablePath
        )

        var report: [String] = []
        switch AuthorizedKeys.add(key, options: options, to: existing) {
        case let .added(text):
            try file.write(text)
            report.append("Authorized this key in \(env.authorizedKeys.path). It can run only `bao-buddy receive` for \"\(profile.displayName)\" (restrict).")
        case .alreadyAuthorized:
            report.append("This key is already authorized in \(env.authorizedKeys.path). Nothing changed.")
        case let .conflict(line):
            throw ReceiveError(
                message: "Line \(line) of \(env.authorizedKeys.path) already authorizes this key in a different way. "
                    + "Remove that line first, then run this command again."
            )
        }
        if !env.receiverAvailable() {
            report.append("Warning: \(ReceiveCommand.missingReceiverMessage) Grants will be refused until you install a build that does.")
        }
        report.append("")
        report.append(remoteLoginSection(env: env))
        report.append("")
        report.append(hostSection(env: env))
        return report.joined(separator: "\n") + "\n"
    }

    private static func remoteLoginSection(env: ReceiveSetupEnvironment) -> String {
        if env.remoteLoginAnswers() {
            return "Remote Login: on. Port 22 answers on 127.0.0.1."
        }
        return """
        Remote Login: off. Nothing answers on 127.0.0.1 port 22.
        Turn it on in System Settings → General → Sharing → Remote Login, and allow only your own user.
        We recommend allowing key logins only: create a file in /etc/ssh/sshd_config.d/ (it needs an administrator) containing
          PasswordAuthentication no
          KbdInteractiveAuthentication no
        """
    }

    private static func hostSection(env: ReceiveSetupEnvironment) -> String {
        let host = env.localHostName()
        let name = env.computerName()
        let user = env.userName()
        let hostKey = readHostKey(at: env.hostKeyPath)
        let shownKey = hostKey ?? "ssh-ed25519 <paste the key from ssh-keyscan>"
        var out = """
        Add this Mac as a remote host on the iPhone (Settings → Add Server → Remote SSH Target, with Deliver Grants Over SSH on):
          Target Name:         \(name)
          Host or IP:          \(host)
          Port:                22
          SSH User:            \(user)
          Pinned SSH Host Key: \(shownKey)
        """
        if hostKey == nil {
            out += "\nCouldn't read \(env.hostKeyPath). Get the host key with: ssh-keyscan -t ed25519 \(host)"
        }
        let target = BaoT3GranterConfig(name: name, host: host, port: 22, user: user, hostKey: shownKey)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let json = (try? encoder.encode(target)).flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
        let indented = json.split(separator: "\n").map { "    " + $0 }.joined(separator: "\n")
        out += "\n\nThe same entry for a profile's remote_targets:\n  \"remote_targets\": [\n\(indented)\n  ]"
        return out
    }

    /// The type and base64 blob of the host's Ed25519 key, without its comment.
    static func readHostKey(at path: String) -> String? {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        for line in text.split(separator: "\n") {
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            if fields.count >= 2, fields[0] == "ssh-ed25519",
               let key = try? SSHPublicKey.parse("\(fields[0]) \(fields[1])") {
                return "\(key.type) \(key.blob)"
            }
        }
        return nil
    }

    /// Whether something accepts a TCP connection at `host:port` within `timeout` seconds.
    static func tcpAnswers(host: String, port: UInt16, timeout: TimeInterval) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, host, &addr.sin_addr) == 1 else { return false }
        let status = withUnsafePointer(to: &addr) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if status == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pfd, 1, Int32(timeout * 1000)) > 0 else { return false }
        var error: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
        return error == 0
    }
}
#endif
