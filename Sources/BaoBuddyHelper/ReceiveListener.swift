#if os(macOS)
import BaoBuddyCore
import BaoBuddySSH
import Foundation

/// Names and paths shared by `receive-setup --listener` and the menu bar app's listener.
enum ReceiveListener {
    static let defaultPort = 22622
    static let portRange = 1024...65535
    /// Posted (with no payload) after the CLI changes `listener.json`.
    static let changedNotification = Notification.Name("com.northcutt.BaoBuddy.Helper.receive-listener-changed")

    static func configURL(base: URL) -> URL {
        base.appendingPathComponent("listener.json")
    }

    static func stateURL(base: URL) -> URL {
        base.appendingPathComponent("listener-state.json")
    }

    static func postChange() {
        DistributedNotificationCenter.default().postNotificationName(
            changedNotification, object: nil, userInfo: nil, deliverImmediately: true
        )
    }
}

/// One key in `listener.json` and the profile it signs in as.
struct ListenerKeyEntry: Codable, Equatable {
    /// `<type> <base64>`, no comment.
    var key: String
    var profileID: String
    var comment: String
    var pairing: AgentPairing?
    enum Access: String, Codable { case tasks, sharedAndTasks }
    // A missing purpose is valid only for an existing shared receiver entry with no pairing.
    var access: Access?
    var tasksOnly: Bool { access == .tasks }

    enum CodingKeys: String, CodingKey {
        case key
        case profileID = "profile_id"
        case comment, pairing, access
    }
}

/// `listener.json`: whether the built-in listener runs, its port, and the keys it accepts. Each
/// key signs in as exactly one profile.
struct ListenerConfig: Codable, Equatable {
    typealias Entry = ListenerKeyEntry

    var enabled: Bool
    var port: Int
    var keys: [Entry]

    static let empty = ListenerConfig(enabled: false, port: ReceiveListener.defaultPort, keys: [])

    enum AddOutcome: Equatable {
        case added
        case alreadyRegistered
    }

    struct RemoveOutcome: Equatable {
        var removed: Int
        /// Profiles this key is registered for other than the one asked about.
        var otherProfiles: [String]
    }

    /// The profile a key signs in as, when the listener is on and the key is registered.
    func profileID(forKey line: String) -> String? {
        guard enabled, let offered = try? SSHPublicKey.parse(line) else { return nil }
        let matches = keys.filter { (try? SSHPublicKey.parse($0.key))?.blob == offered.blob }
        guard matches.count == 1, let profileID = matches.first?.profileID,
              ReceiverConfig.isSafeProfileID(profileID) else { return nil }
        return profileID
    }

    mutating func add(_ key: SSHPublicKey, profileID: String) throws -> AddOutcome {
        guard ReceiverConfig.isSafeProfileID(profileID) else {
            throw ReceiveError(message: "This profile's id has characters that can't be used here. Re-import the profile.")
        }
        if let existing = keys.first(where: { (try? SSHPublicKey.parse($0.key))?.blob == key.blob }) {
            guard existing.profileID == profileID else {
                throw ReceiveError(
                    message: "This key is already registered with the listener for another profile (\(existing.profileID)). "
                        + "A key can deliver grants for only one profile. Remove it first with --remove, then run this command again."
                )
            }
            guard !existing.tasksOnly else {
                throw ReceiveError(message: "This key is paired for task approvals only. Unpair the phone before granting shared access.")
            }
            return .alreadyRegistered
        }
        keys.append(Entry(key: "\(key.type) \(key.blob)", profileID: profileID, comment: key.comment))
        return .added
    }

    mutating func remove(_ key: SSHPublicKey, profileID: String) -> RemoveOutcome {
        var outcome = RemoveOutcome(removed: 0, otherProfiles: [])
        keys.removeAll { entry in
            guard (try? SSHPublicKey.parse(entry.key))?.blob == key.blob else { return false }
            if entry.profileID == profileID {
                outcome.removed += 1
                return true
            }
            outcome.otherProfiles.append(entry.profileID)
            return false
        }
        return outcome
    }

    mutating func pair(_ key: SSHPublicKey, invitation: AgentPairing) throws {
        guard AgentPairing.fingerprint("\(key.type) \(key.blob)") == invitation.phoneKey else {
            throw AgentTaskError.invalidPairing
        }
        if let index = keys.firstIndex(where: { AgentPairing.fingerprint($0.key) == invitation.phoneKey }) {
            guard keys[index].profileID == invitation.profileID else { throw AgentTaskError.invalidPairing }
            keys[index].pairing = invitation
            if keys[index].access == nil { keys[index].access = .sharedAndTasks }
        } else {
            _ = try add(key, profileID: invitation.profileID)
            keys[keys.count - 1].pairing = invitation
            keys[keys.count - 1].access = .tasks
        }
        enabled = true
        try validate()
    }

    mutating func unpair(_ id: UUID) {
        guard let index = keys.firstIndex(where: { $0.pairing?.id == id }) else { return }
        if keys[index].tasksOnly {
            keys.remove(at: index)
        } else {
            keys[index].pairing = nil
            keys[index].access = nil
        }
        if keys.isEmpty { enabled = false }
    }

    func entry(for line: String) -> Entry? {
        guard let id = profileID(forKey: line) else { return nil }
        return keys.first { $0.profileID == id && AgentPairing.fingerprint($0.key) == AgentPairing.fingerprint(line) }
    }

    /// Refuses a file BaoBuddy wouldn't have written: a bad port, a malformed key, an unsafe
    /// profile id, or one key listed twice.
    func validate() throws {
        guard ReceiveListener.portRange.contains(port) else {
            throw ReceiveError(message: "listener.json has port \(port); use a port from 1024 to 65535.")
        }
        var seen = Set<String>()
        for entry in keys {
            guard let key = try? SSHPublicKey.parse(entry.key) else {
                throw ReceiveError(message: "listener.json has a key that isn't a valid ssh-ed25519 or ecdsa-sha2-nistp256 public key.")
            }
            guard ReceiverConfig.isSafeProfileID(entry.profileID) else {
                throw ReceiveError(message: "listener.json has a profile id with characters that can't be used.")
            }
            if let pairing = entry.pairing {
                guard entry.access != nil, pairing.profileID == entry.profileID, pairing.phoneKey == AgentPairing.fingerprint(entry.key),
                      pairing.target.port == port else { throw AgentTaskError.invalidPairing }
            } else if entry.access != nil { throw AgentTaskError.invalidPairing }
            guard seen.insert(key.blob).inserted else {
                throw ReceiveError(message: "listener.json lists the same key more than once.")
            }
        }
    }
}

/// Reads and writes `listener.json`. It's as trusted as `authorized_keys`, so it must be a
/// regular file owned by this user that nobody else can write.
struct ListenerConfigFile {
    let url: URL

    /// The saved configuration, or `ListenerConfig.empty` when there is no file.
    func read() throws -> ListenerConfig {
        var info = stat()
        guard lstat(url.path, &info) == 0 else {
            if errno == ENOENT { return .empty }
            throw ReceiveError(message: "Couldn't read \(url.path): \(String(cString: strerror(errno))).")
        }
        guard (info.st_mode & S_IFMT) == S_IFREG else {
            throw ReceiveError(message: "\(url.path) isn't a regular file, so BaoBuddy won't use it.")
        }
        guard info.st_uid == getuid() else {
            throw ReceiveError(message: "\(url.path) isn't owned by you, so BaoBuddy won't use it.")
        }
        guard info.st_mode & 0o022 == 0 else {
            throw ReceiveError(message: "Other users can change \(url.path), so BaoBuddy won't use it. Run: chmod 600 \(url.path)")
        }
        let data = try Data(contentsOf: url)
        let config: ListenerConfig
        do {
            config = try JSONDecoder().decode(ListenerConfig.self, from: data)
        } catch {
            throw ReceiveError(message: "\(url.path) isn't valid listener settings.")
        }
        try config.validate()
        return config
    }

    func write(_ config: ListenerConfig) throws {
        try config.validate()
        try ReceiverFiles.ensurePrivateDirectory(url.deletingLastPathComponent())
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        try ReceiverFiles.writeIfChanged(try encoder.encode(config) + Data("\n".utf8), to: url)
    }

    /// The profile a key signs in as. Reads the file on every call, so key changes need no restart.
    func authorize(_ line: String) -> String? {
        (try? read())?.profileID(forKey: line)
    }
}

/// `listener-state.json`: what the menu bar app's listener is doing, for `receive-setup` to report.
struct ListenerState: Codable, Equatable {
    var listening: Bool
    var port: Int?
    var pid: Int32?
    var error: String?

    static func read(base: URL) -> ListenerState? {
        guard let data = try? Data(contentsOf: ReceiveListener.stateURL(base: base)) else { return nil }
        return try? JSONDecoder().decode(ListenerState.self, from: data)
    }

    func write(base: URL) throws {
        try ReceiverFiles.ensurePrivateDirectory(base)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        try ReceiverFiles.writeIfChanged(try encoder.encode(self) + Data("\n".utf8), to: ReceiveListener.stateURL(base: base))
    }

    static func remove(base: URL) {
        try? FileManager.default.removeItem(at: ReceiveListener.stateURL(base: base))
    }

    /// Whether the process that wrote this state is still running.
    var writerIsAlive: Bool {
        guard let pid, pid > 0 else { return false }
        return kill(pid, 0) == 0 || errno == EPERM
    }
}

// MARK: - Running the receiver for one exec request

struct ListenerProcessRequest: Equatable, Sendable {
    var executable: URL
    var arguments: [String]
    var environment: [String: String]
    var stdin: Data
    var timeoutSeconds: TimeInterval
    var maxOutputBytes: Int
}

/// Starts a process, feeds it standard input and collects its output. Tests substitute it.
protocol ListenerProcessRunner: Sendable {
    func run(_ request: ListenerProcessRequest) async -> SSHExecServer.Output
}

/// Runs what sshd would run for a forced command: `<this app> receive --profile <id>`, with a
/// minimal environment and the client's command in `SSH_ORIGINAL_COMMAND`. No shell is involved.
struct ListenerCommandHandler: Sendable {
    static let timeoutSeconds: TimeInterval = 60
    static let maxOutputBytes = 1 << 20
    static let timeoutExitStatus: Int32 = 124

    let executable: URL
    let baseEnvironment: [String: String]
    let runner: any ListenerProcessRunner

    func handle(profileID: String, command: String, stdin: Data) async -> SSHExecServer.Output {
        guard ReceiverConfig.isSafeProfileID(profileID) else {
            return .init(stderr: Data("This key's profile id can't be used.\n".utf8), exitStatus: 1)
        }
        return await runner.run(request(profileID: profileID, command: command, stdin: stdin))
    }

    func request(profileID: String, command: String, stdin: Data) -> ListenerProcessRequest {
        ListenerProcessRequest(
            executable: executable,
            arguments: ["receive", "--profile", profileID],
            environment: Self.environment(base: baseEnvironment, command: command),
            stdin: stdin,
            timeoutSeconds: Self.timeoutSeconds,
            maxOutputBytes: Self.maxOutputBytes
        )
    }

    /// `HOME`, `USER`, `LOGNAME`, a fixed `PATH`, `TMPDIR` when set, and `SSH_ORIGINAL_COMMAND`.
    static func environment(base: [String: String], command: String) -> [String: String] {
        let user = base["USER"] ?? NSUserName()
        var env: [String: String] = [
            "HOME": base["HOME"] ?? NSHomeDirectory(),
            "USER": user,
            "LOGNAME": base["LOGNAME"] ?? user,
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "SSH_ORIGINAL_COMMAND": command
        ]
        if let tmp = base["TMPDIR"], !tmp.isEmpty { env["TMPDIR"] = tmp }
        return env
    }
}

/// `posix_spawn` with only standard input, output and error passed on, read and written without
/// blocking so a full pipe never stalls the other, and a deadline: SIGTERM at the timeout, then
/// SIGKILL two seconds later.
struct PosixListenerProcessRunner: ListenerProcessRunner {
    func run(_ request: ListenerProcessRequest) async -> SSHExecServer.Output {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                continuation.resume(returning: Self.runBlocking(request))
            }
        }
    }

    private static func failure(_ message: String) -> SSHExecServer.Output {
        .init(stderr: Data((message + "\n").utf8), exitStatus: 1)
    }

    static func runBlocking(_ request: ListenerProcessRequest) -> SSHExecServer.Output {
        var input: [Int32] = [-1, -1]
        var output: [Int32] = [-1, -1]
        var errors: [Int32] = [-1, -1]
        guard pipe(&input) == 0 else { return failure("Couldn't start BaoBuddy's receiver.") }
        guard pipe(&output) == 0 else {
            input.forEach { close($0) }
            return failure("Couldn't start BaoBuddy's receiver.")
        }
        guard pipe(&errors) == 0 else {
            (input + output).forEach { close($0) }
            return failure("Couldn't start BaoBuddy's receiver.")
        }
        for fd in [input[1], output[0], errors[0]] {
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        }
        // Writing to a child that already exited must not raise SIGPIPE in the app.
        _ = fcntl(input[1], F_SETNOSIGPIPE, 1)

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_adddup2(&actions, input[0], STDIN_FILENO)
        posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, errors[1], STDERR_FILENO)

        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        // Close every descriptor the app holds except the three above, and reset signals.
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        var noSignals = sigset_t()
        sigemptyset(&noSignals)
        posix_spawnattr_setsigmask(&attributes, &noSignals)
        var allSignals = sigset_t()
        sigfillset(&allSignals)
        posix_spawnattr_setsigdefault(&attributes, &allSignals)

        let argv = ([request.executable.path] + request.arguments).map { strdup($0) } + [nil]
        let envp = request.environment.sorted { $0.key < $1.key }.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer {
            argv.forEach { free($0) }
            envp.forEach { free($0) }
        }
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, request.executable.path, &actions, &attributes, argv, envp)
        close(input[0])
        close(output[1])
        close(errors[1])
        guard spawned == 0 else {
            close(input[1])
            close(output[0])
            close(errors[0])
            return failure("Couldn't start BaoBuddy's receiver: \(String(cString: strerror(spawned)))")
        }

        var stdinFD: Int32? = input[1]
        var stdoutFD: Int32? = output[0]
        var stderrFD: Int32? = errors[0]
        var stdout = Data()
        var stderr = Data()
        var written = 0
        let start = Date()
        let deadline = start.addingTimeInterval(request.timeoutSeconds)
        var timedOut = false
        var killAt: Date?
        var giveUpAt: Date?
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)

        func closeStdin() {
            if let fd = stdinFD { close(fd) }
            stdinFD = nil
        }
        if request.stdin.isEmpty { closeStdin() }

        func enforceDeadline(_ now: Date) {
            if !timedOut, now >= deadline {
                timedOut = true
                kill(pid, SIGTERM)
                killAt = now.addingTimeInterval(2)
                giveUpAt = now.addingTimeInterval(3)
            }
            if let at = killAt, now >= at {
                kill(pid, SIGKILL)
                killAt = nil
            }
        }

        while stdoutFD != nil || stderrFD != nil {
            let now = Date()
            enforceDeadline(now)
            // A grandchild that keeps the pipes open can't hold this thread past the deadline.
            if let giveUpAt, now >= giveUpAt { break }
            var fds: [pollfd] = []
            if let fd = stdoutFD { fds.append(pollfd(fd: fd, events: Int16(POLLIN), revents: 0)) }
            if let fd = stderrFD { fds.append(pollfd(fd: fd, events: Int16(POLLIN), revents: 0)) }
            if let fd = stdinFD { fds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)) }
            let ready = poll(&fds, nfds_t(fds.count), 200)
            if ready < 0, errno != EINTR { break }
            guard ready > 0 else { continue }
            for entry in fds where entry.revents != 0 {
                if entry.fd == stdinFD {
                    let remaining = request.stdin.count - written
                    let count = request.stdin.withUnsafeBytes { raw -> Int in
                        guard let base = raw.baseAddress else { return 0 }
                        return Darwin.write(entry.fd, base.advanced(by: written), min(remaining, 64 * 1024))
                    }
                    if count > 0 {
                        written += count
                        if written >= request.stdin.count { closeStdin() }
                    } else if count < 0, errno != EAGAIN, errno != EINTR {
                        closeStdin()
                    }
                    continue
                }
                let count = read(entry.fd, &buffer, buffer.count)
                if count > 0 {
                    // Keep draining past the cap so the child never blocks on a full pipe.
                    if entry.fd == stdoutFD {
                        stdout.append(contentsOf: buffer[..<min(count, max(0, request.maxOutputBytes - stdout.count))])
                    } else {
                        stderr.append(contentsOf: buffer[..<min(count, max(0, request.maxOutputBytes - stderr.count))])
                    }
                } else if count == 0 || (errno != EAGAIN && errno != EINTR) {
                    close(entry.fd)
                    if entry.fd == stdoutFD { stdoutFD = nil } else { stderrFD = nil }
                }
            }
        }
        closeStdin()
        if let fd = stdoutFD { close(fd) }
        if let fd = stderrFD { close(fd) }

        var status: Int32 = 0
        while true {
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { break }
            if result < 0, errno != EINTR { break }
            enforceDeadline(Date())
            usleep(10_000)
        }

        if timedOut {
            let seconds = Int(request.timeoutSeconds)
            return .init(
                stdout: stdout,
                stderr: Data("BaoBuddy stopped the receiver after \(seconds) seconds.\n".utf8),
                exitStatus: ListenerCommandHandler.timeoutExitStatus
            )
        }
        let signal = status & 0x7f
        let exitStatus = signal == 0 ? (status >> 8) & 0xff : 128 + signal
        return .init(stdout: stdout, stderr: stderr, exitStatus: exitStatus)
    }
}
#endif
