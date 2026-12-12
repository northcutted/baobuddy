#if os(macOS)
import Foundation

enum ReceiverSocketError: Error, LocalizedError, Equatable {
    case pathTooLong(length: Int, limit: Int)
    case notASocket(String)
    case system(String, Int32)

    var errorDescription: String? {
        switch self {
        case let .pathTooLong(length, limit):
            return "The receiver socket path is \(length) bytes long, but a Unix socket path can hold at most \(limit). Use a shorter home directory path."
        case let .notASocket(path):
            return "\(path) exists and isn't a socket, so BaoBuddy left it alone."
        case let .system(what, code):
            return "\(what): \(String(cString: strerror(code)))"
        }
    }
}

/// Low-level helpers for the receiver store's Unix domain socket.
enum ReceiverSocket {
    static func address(for path: String) throws -> sockaddr_un {
        var addr = sockaddr_un()
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard !bytes.isEmpty, bytes.count < capacity else {
            throw ReceiverSocketError.pathTooLong(length: bytes.count, limit: capacity - 1)
        }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (index, byte) in bytes.enumerated() { raw[index] = byte }
            raw[bytes.count] = 0
        }
        return addr
    }

    private static func withAddress<T>(_ addr: sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var copy = addr
        return withUnsafePointer(to: &copy) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }

    private static func newSocket() throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ReceiverSocketError.system("Couldn't create the socket", errno) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        return fd
    }

    /// Connects to the socket at `path`, returning a descriptor the caller must close.
    static func connect(path: String) throws -> Int32 {
        let addr = try address(for: path)
        let fd = try newSocket()
        let status = withAddress(addr) { Darwin.connect(fd, $0, $1) }
        guard status == 0 else {
            let code = errno
            close(fd)
            throw ReceiverSocketError.system("Couldn't connect to the receiver socket", code)
        }
        return fd
    }

    /// Binds and listens at `path`. The caller removes any stale file first.
    static func listen(path: String) throws -> Int32 {
        let addr = try address(for: path)
        let fd = try newSocket()
        guard withAddress(addr, { Darwin.bind(fd, $0, $1) }) == 0 else {
            let code = errno
            close(fd)
            throw ReceiverSocketError.system("Couldn't bind the receiver socket", code)
        }
        guard chmod(path, 0o600) == 0, Darwin.listen(fd, 16) == 0 else {
            let code = errno
            close(fd)
            unlink(path)
            throw ReceiverSocketError.system("Couldn't set up the receiver socket", code)
        }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        return fd
    }

    enum ReadResult: Equatable {
        case message(Data)
        case tooLarge
        case timedOut
        case closed
    }

    /// Reads up to the first newline, or to end of input, within `deadline`.
    static func readMessage(fd: Int32, maxBytes: Int, deadline: Date) -> ReadResult {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else { return .timedOut }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, Int32(min(remaining * 1000, 1000)) + 1)
            if ready < 0 {
                if errno == EINTR { continue }
                return .closed
            }
            if ready == 0 { continue }
            let count = read(fd, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                return .closed
            }
            if count == 0 {
                return data.isEmpty ? .closed : .message(data)
            }
            if let newline = buffer[..<count].firstIndex(of: 0x0A) {
                data.append(contentsOf: buffer[..<newline])
                return data.count > maxBytes ? .tooLarge : .message(data)
            }
            data.append(contentsOf: buffer[..<count])
            if data.count > maxBytes { return .tooLarge }
        }
    }

    @discardableResult
    static func writeAll(fd: Int32, _ data: Data, deadline: Date) -> Bool {
        var offset = 0
        return data.withUnsafeBytes { raw -> Bool in
            while offset < raw.count {
                guard deadline.timeIntervalSinceNow > 0 else { return false }
                let written = write(fd, raw.baseAddress?.advanced(by: offset), raw.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    if errno == EAGAIN {
                        usleep(5000)
                        continue
                    }
                    return false
                }
                offset += written
            }
            return true
        }
    }
}

/// Serves store requests on a Unix socket for the menu bar app. The handler does the work; this
/// type only accepts connections, checks who is calling and moves bytes.
final class ReceiverStoreServer: @unchecked Sendable {
    enum StartOutcome: Equatable {
        case listening
        /// Another BaoBuddy already answers on this socket, so this one left it alone.
        case alreadyRunning
    }

    private static let maxConnections = 16

    private let socketPath: String
    private let respond: @Sendable (Data) -> Data
    private let readTimeout: TimeInterval
    private let maxMessageBytes: Int
    private let log: @Sendable (String) -> Void
    private let lock = NSLock()
    private let workers = DispatchQueue(label: "baobuddy.receiver-store.workers", attributes: .concurrent)
    private let finished = DispatchSemaphore(value: 0)
    private var stopRequested = false
    private var running = false
    private var active = 0

    convenience init(
        socketPath: String,
        handler: ReceiverStoreHandler,
        readTimeout: TimeInterval = 5,
        maxMessageBytes: Int = ReceiverStoreWire.maxMessageBytes,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.init(socketPath: socketPath, respond: { handler.handle($0) },
                  readTimeout: readTimeout, maxMessageBytes: maxMessageBytes, log: log)
    }

    init(
        socketPath: String,
        respond: @escaping @Sendable (Data) -> Data,
        readTimeout: TimeInterval = 5,
        maxMessageBytes: Int = ReceiverStoreWire.maxMessageBytes,
        log: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.socketPath = socketPath
        self.respond = respond
        self.readTimeout = readTimeout
        self.maxMessageBytes = maxMessageBytes
        self.log = log
    }

    func start() throws -> StartOutcome {
        _ = try ReceiverSocket.address(for: socketPath)
        let directory = (socketPath as NSString).deletingLastPathComponent
        let fm = FileManager.default
        try fm.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory)

        var info = stat()
        if lstat(socketPath, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFSOCK else { throw ReceiverSocketError.notASocket(socketPath) }
            if let probe = try? ReceiverSocket.connect(path: socketPath) {
                close(probe)
                log("Another BaoBuddy is already serving \(socketPath); leaving it alone.")
                return .alreadyRunning
            }
            unlink(socketPath)
        }

        let listener = try ReceiverSocket.listen(path: socketPath)
        lock.lock()
        running = true
        stopRequested = false
        lock.unlock()
        let thread = Thread { [self] in acceptLoop(listener) }
        thread.name = "BaoBuddy receiver store"
        thread.start()
        return .listening
    }

    /// Stops accepting, waits briefly for the loop to end and removes the socket file.
    func stop() {
        lock.lock()
        guard running else {
            lock.unlock()
            return
        }
        stopRequested = true
        lock.unlock()
        _ = finished.wait(timeout: .now() + 2)
    }

    private var shouldStop: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopRequested
    }

    private func acceptLoop(_ listener: Int32) {
        while !shouldStop {
            var pfd = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            guard poll(&pfd, 1, 200) > 0 else { continue }
            let client = accept(listener, nil, nil)
            guard client >= 0 else { continue }
            // Accepted sockets inherit non-blocking mode on macOS; reads use poll, writes block.
            _ = fcntl(client, F_SETFL, fcntl(client, F_GETFL) & ~O_NONBLOCK)
            var on: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            var timeout = timeval(tv_sec: Int(readTimeout), tv_usec: 0)
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

            lock.lock()
            let admitted = active < Self.maxConnections
            if admitted { active += 1 }
            lock.unlock()
            guard admitted else {
                close(client)
                continue
            }
            workers.async { [self] in
                serve(client)
                close(client)
                lock.lock()
                active -= 1
                lock.unlock()
            }
        }
        close(listener)
        unlink(socketPath)
        lock.lock()
        running = false
        lock.unlock()
        finished.signal()
    }

    private func serve(_ client: Int32) {
        var uid: uid_t = 0
        var gid: gid_t = 0
        // Anyone but this user gets no answer at all.
        guard getpeereid(client, &uid, &gid) == 0, uid == getuid() else { return }

        let deadline = Date().addingTimeInterval(readTimeout)
        let answer: Data
        switch ReceiverSocket.readMessage(fd: client, maxBytes: maxMessageBytes, deadline: deadline) {
        case let .message(request):
            answer = respond(request)
        case .tooLarge:
            answer = ReceiverStoreHandler.errorResponse("The request is too large.")
        case .timedOut:
            answer = ReceiverStoreHandler.errorResponse("Timed out waiting for the request.")
        case .closed:
            return
        }
        ReceiverSocket.writeAll(fd: client, answer + Data("\n".utf8), deadline: Date().addingTimeInterval(readTimeout))
    }
}

/// Sends one request to the menu bar app and returns its answer.
struct ReceiverStoreClient: Sendable {
    enum Failure: Error, Equatable {
        case notRunning
        case other(String)
    }

    var socketPath: String
    /// Asks macOS to start the app. Called at most once, when the first connection fails.
    var launchApp: @Sendable () -> Void
    var retryInterval: TimeInterval = 0.2
    // The receiver gives its store command 10 seconds in all. Starting the app and getting its
    // answer must fit inside that, or the receiver reports a timeout instead of our message.
    var retryWindow: TimeInterval = 5
    var responseTimeout: TimeInterval = 4

    func roundTrip(_ request: Data) throws -> Data {
        let fd = try connectLaunchingIfNeeded()
        defer { close(fd) }
        let deadline = Date().addingTimeInterval(responseTimeout)
        guard ReceiverSocket.writeAll(fd: fd, request + Data("\n".utf8), deadline: deadline) else {
            throw Failure.other("BaoBuddy closed the connection before taking the request.")
        }
        switch ReceiverSocket.readMessage(fd: fd, maxBytes: ReceiverStoreWire.maxMessageBytes, deadline: deadline) {
        case let .message(answer): return answer
        case .tooLarge: throw Failure.other("BaoBuddy's answer was too large.")
        case .timedOut: throw Failure.other("BaoBuddy didn't answer in time.")
        case .closed: throw Failure.other("BaoBuddy closed the connection without answering.")
        }
    }

    private func connectLaunchingIfNeeded() throws -> Int32 {
        if let fd = try attempt() { return fd }
        launchApp()
        let deadline = Date().addingTimeInterval(retryWindow)
        while Date() < deadline {
            usleep(UInt32(retryInterval * 1_000_000))
            if let fd = try attempt() { return fd }
        }
        throw Failure.notRunning
    }

    private func attempt() throws -> Int32? {
        do {
            return try ReceiverSocket.connect(path: socketPath)
        } catch let error as ReceiverSocketError {
            if case .pathTooLong = error { throw Failure.other(error.localizedDescription) }
            return nil
        }
    }
}
#endif
