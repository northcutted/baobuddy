#if os(macOS)
import Foundation

/// Where the receiver's files and the store socket live on this Mac.
enum ReceiverPaths {
    static var defaultBase: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/baobuddy", isDirectory: true)
    }

    static func socketPath(base: URL) -> String {
        base.appendingPathComponent("receiver.sock").path
    }

    static func profileDirectory(base: URL, profileID: String) -> URL {
        base.appendingPathComponent("receiver", isDirectory: true).appendingPathComponent(profileID, isDirectory: true)
    }
}

/// The running executable's real path, with symlinks resolved.
enum RunningExecutable {
    static func realURL() -> URL? {
        var size: UInt32 = 0
        _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size))
        guard _NSGetExecutablePath(&buffer, &size) == 0 else { return nil }
        let raw = String(bytes: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, encoding: .utf8) ?? ""
        guard let resolved = realpath(raw, nil) else { return URL(fileURLWithPath: raw).resolvingSymlinksInPath() }
        defer { free(resolved) }
        return URL(fileURLWithPath: String(validatingCString: resolved) ?? raw)
    }

    /// The `.app` that contains `executable` as `X.app/Contents/MacOS/<name>`, if any.
    static func enclosingApp(of executable: URL) -> URL? {
        let macOS = executable.deletingLastPathComponent()
        let contents = macOS.deletingLastPathComponent()
        let app = contents.deletingLastPathComponent()
        guard macOS.lastPathComponent == "MacOS", contents.lastPathComponent == "Contents",
              app.pathExtension == "app" else { return nil }
        return app
    }
}

/// `bao-buddy receiver-store --profile <id>`: the receiver's credential store command. It passes
/// one request to the menu bar app over its socket and prints the app's `result`.
enum ReceiverStoreCommand {
    static let notRunningMessage = "BaoBuddy isn't running on this Mac. Open BaoBuddy, or turn on Launch at Login, and try again."

    /// Starts the app in the background when this executable lives inside an app bundle.
    static func appLauncher(executable: URL?) -> @Sendable () -> Void {
        guard let executable, let app = RunningExecutable.enclosingApp(of: executable) else { return {} }
        return {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
            process.arguments = ["-g", "-j", app.path]
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try? process.run()
            process.waitUntilExit()
        }
    }

    static func liveClient(base: URL = ReceiverPaths.defaultBase) -> ReceiverStoreClient {
        ReceiverStoreClient(
            socketPath: ReceiverPaths.socketPath(base: base),
            launchApp: appLauncher(executable: RunningExecutable.realURL())
        )
    }

    /// Reads standard input up to the request cap. A longer input is reported as oversized.
    static func readStandardInput() -> (data: Data, oversized: Bool) {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16 * 1024)
        while true {
            let count = read(STDIN_FILENO, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR { continue }
                break
            }
            if count == 0 { break }
            data.append(contentsOf: buffer[..<count])
            if data.count > ReceiverStoreWire.maxMessageBytes { return (Data(), true) }
        }
        return (data, false)
    }

    /// Returns the exit status. Writes only the result to `stdout` and one line to `stderr`.
    static func run(
        args: [String],
        input: Data,
        inputOversized: Bool = false,
        client: ReceiverStoreClient,
        stdout: (Data) -> Void,
        stderr: (String) -> Void
    ) -> Int32 {
        guard let profileID = parseProfile(args) else {
            stderr("usage: bao-buddy receiver-store --profile <profile id>")
            return 2
        }
        if inputOversized {
            stderr("The request is too large.")
            return 1
        }
        guard var request = (try? JSONSerialization.jsonObject(with: input)) as? [String: Any] else {
            stderr("The request isn't a JSON object.")
            return 1
        }
        let token = request["token"] as? String
        request["profile"] = profileID
        guard let body = try? JSONSerialization.data(withJSONObject: request, options: [.sortedKeys, .withoutEscapingSlashes]) else {
            stderr("The request couldn't be encoded.")
            return 1
        }

        let answer: Data
        do {
            answer = try client.roundTrip(body)
        } catch ReceiverStoreClient.Failure.notRunning {
            stderr(notRunningMessage)
            return 1
        } catch ReceiverStoreClient.Failure.other(let message) {
            stderr(oneLine(message, redacting: token))
            return 1
        } catch {
            stderr("Couldn't reach BaoBuddy.")
            return 1
        }

        guard let reply = (try? JSONSerialization.jsonObject(with: answer)) as? [String: Any],
              let ok = reply["ok"] as? Bool else {
            stderr("BaoBuddy's answer couldn't be read.")
            return 1
        }
        guard ok else {
            stderr(oneLine(reply["error"] as? String ?? "The store request failed.", redacting: token))
            return 1
        }
        guard let result = reply["result"] as? [String: Any],
              let out = try? JSONSerialization.data(withJSONObject: result, options: [.sortedKeys, .withoutEscapingSlashes]) else {
            stderr("BaoBuddy's answer couldn't be read.")
            return 1
        }
        stdout(out + Data("\n".utf8))
        return 0
    }

    private static func parseProfile(_ args: [String]) -> String? {
        if args.count == 2, args[0] == "--profile", !args[1].isEmpty { return args[1] }
        if args.count == 1, args[0].hasPrefix("--profile="), args[0].count > "--profile=".count {
            return String(args[0].dropFirst("--profile=".count))
        }
        return nil
    }

    /// One printable line of at most 300 characters, without the request's token.
    static func oneLine(_ text: String, redacting secret: String?) -> String {
        var line = text
        if let secret, !secret.isEmpty {
            line = line.replacingOccurrences(of: secret, with: "[token]")
        }
        let printable = line.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : String($0) }.joined()
        return String(printable.trimmingCharacters(in: .whitespaces).prefix(300))
    }
}
#endif
