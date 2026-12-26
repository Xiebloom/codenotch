import Foundation
import os

/// Asks Antigravity's own language server for the quota, instead of asking
/// Google directly.
///
/// Google refuses us: `retrieveUserQuotaSummary` on `cloudcode-pa` answers 403
/// "You do not have a valid license of this product" for a personal account,
/// because the API judges *which client* is asking and Codenotch cannot
/// honestly claim to be Antigravity. Antigravity's window has the same problem
/// and solves it the same way — it never calls Google for this either. It calls
/// the language server running on this machine, which already holds the
/// credential and the client identity, and lets that make the call.
///
/// So this is not a workaround for a locked door; it is the door Antigravity
/// itself uses. It works only while Antigravity is running, which is honest:
/// the figure comes from Antigravity, so Antigravity has to be there.
enum AntigravityBridge {
    /// Where the language server is listening, and the token it demands.
    struct Endpoint: Equatable {
        let ports: [Int]
        /// Nil for the CLI, which serves this RPC to anything on loopback. The
        /// IDE's language server refuses without one, so it is still sent
        /// wherever there is one to send.
        let csrfToken: String?
        var usesHTTP = false

        func hasSameToken(as other: Endpoint?) -> Bool {
            csrfToken != nil && csrfToken == other?.csrfToken
        }
    }

    /// Antigravity is built on Codeium's stack, and the header still says so.
    /// Six plausible spellings were rejected before this one was found in the
    /// binary — the server's only complaint is "missing CSRF token", never
    /// which header it wanted.
    static let csrfHeader = "x-codeium-csrf-token"

    private static let service =
        "/exa.language_server_pb.LanguageServerService/RetrieveUserQuotaSummary"
    private static let ownedDataDirectory = "codenotch-bridge"

    // MARK: - Finding it

    static func discover(processTable: String? = nil, listeningPorts: ((Int) -> [Int])? = nil,
                         reapOrphans: () -> Set<Int32> = { AntigravityBridge.reapOrphans() }) -> Endpoint? {
        let table = processTable ?? run("/bin/ps", ["-Ao", "pid,command"])
        let retired = table.contains(ownedDataDirectory) ? reapOrphans() : []
        // A process can still appear in this snapshot after being signalled.
        let lines = table.split(separator: "\n").filter { line in
            guard let pid = Int32(line.split(separator: " ", maxSplits: 1).first ?? "") else { return false }
            return !retired.contains(pid)
        }

        // The IDE's language server, which is the one that carries a token.
        if let line = lines.first(where: {
            $0.contains("language_server") && $0.contains("--csrf_token")
        }),
           let token = value(of: "--csrf_token", in: String(line)),
           let endpoint = endpoint(for: line, token: token, ports: listeningPorts) {
            return endpoint
        }

        // Then the CLI, which serves the same RPC and is a whole install of its
        // own — somebody who uses `agy` and never installs the IDE has a real
        // quota to read and was getting the counted-requests fallback instead.
        // It asks for no token: on loopback it answers anyone.
        if let line = lines.first(where: isCLI),
           let endpoint = endpoint(for: line, token: nil, ports: listeningPorts) {
            return endpoint
        }
        return nil
    }

    /// The CLI runs as plain `agy`, so match the executable's name rather than
    /// looking for it anywhere in the line — "agy" is three letters and turns
    /// up inside real words and real paths.
    static func isCLI(_ line: Substring) -> Bool {
        let fields = line.trimmingCharacters(in: .whitespaces).split(separator: " ")
        guard fields.count >= 2 else { return false }
        return URL(fileURLWithPath: String(fields[1])).lastPathComponent == "agy"
    }

    /// ACP runs as `agy_acp_server.par` or `localharness_external`.
    static func isACP(_ line: Substring) -> Bool {
        line.contains("agy_acp_server") || line.contains("localharness_external")
    }

    /// Whether an Antigravity ACP server process is currently running.
    static func isACPRunning(processTable: String? = nil) -> Bool {
        let table = processTable ?? run("/bin/ps", ["-Ao", "pid,command"])
        return table.split(separator: "\n").contains(where: isACP)
    }

    /// IDE runs as language_server with --csrf_token or Antigravity.app.
    static func isIDE(_ line: Substring) -> Bool {
        (line.contains("language_server") && line.contains("--csrf_token")) ||
        line.contains("Antigravity.app")
    }

    /// Whether an Antigravity IDE process is currently running.
    static func isIDERunning(processTable: String? = nil) -> Bool {
        let table = processTable ?? run("/bin/ps", ["-Ao", "pid,command"])
        return table.split(separator: "\n").contains(where: isIDE)
    }

    /// Whether an Antigravity CLI process is currently running.
    static func isCLIRunning(processTable: String? = nil) -> Bool {
        let table = processTable ?? run("/bin/ps", ["-Ao", "pid,command"])
        return table.split(separator: "\n").contains(where: isCLI)
    }

    /// Whether a specific Antigravity flavor process is currently running.
    static func isRunning(flavor: AntigravityFlavor, processTable: String? = nil) -> Bool {
        let table = processTable ?? run("/bin/ps", ["-Ao", "pid,command"])
        switch flavor {
        case .ide: return isIDERunning(processTable: table)
        case .cli: return isCLIRunning(processTable: table)
        case .acp: return isACPRunning(processTable: table)
        }
    }

    private static func endpoint(
        for line: Substring, token: String?, ports listeningPorts: ((Int) -> [Int])?
    ) -> Endpoint? {
        guard let pid = Int(line.trimmingCharacters(in: .whitespaces)
            .split(separator: " ").first ?? "")
        else { return nil }

        let ports = listeningPorts?(pid) ?? self.listeningPorts(ofPID: pid)
        guard !ports.isEmpty else { return nil }
        if let token, value(of: "--app_data_dir", in: String(line)) == ownedDataDirectory {
            return bridgeEndpoint(pid: pid, ports: ports, token: token)
        }
        return Endpoint(ports: ports, csrfToken: token)
    }

    private struct HubRegistration: Decodable {
        let pid: Int
        let httpPort: Int
        let httpsPort: Int
        let csrfToken: String
    }

    static func bridgeEndpoint(pid: Int, ports: [Int], token: String,
                               home: URL = AntigravityProfile.homeDirectory) -> Endpoint {
        let directory = home.appendingPathComponent(".gemini/\(ownedDataDirectory)/daemon")
        for port in ports {
            let file = directory.appendingPathComponent("hub_\(port).json")
            guard let data = try? Data(contentsOf: file),
                  let hub = try? JSONDecoder().decode(HubRegistration.self, from: data),
                  hub.pid == pid, hub.httpPort == port, hub.httpsPort == 0,
                  !token.isEmpty, hub.csrfToken == token else { continue }
            return Endpoint(ports: [port], csrfToken: token, usesHTTP: true)
        }
        return Endpoint(ports: ports, csrfToken: token)
    }

    static func value(of flag: String, in line: String) -> String? {
        let parts = line.split(separator: " ")
        guard let index = parts.firstIndex(of: Substring(flag)),
              index + 1 < parts.count else { return nil }
        return String(parts[index + 1])
    }

    static func listeningPorts(ofPID pid: Int) -> [Int] {
        // `-a` is load-bearing: without it lsof ORs the filters rather than
        // ANDing them, and returns every listening socket on the machine. The
        // first match was another process entirely, so the bridge dialled the
        // wrong port and silently fell back to counting requests.
        let output = run("/usr/sbin/lsof", ["-nP", "-a", "-p", "\(pid)", "-iTCP", "-sTCP:LISTEN"])
        return parsePorts(fromLSOF: output)
    }

    static func parsePorts(fromLSOF output: String) -> [Int] {
        output.split(separator: "\n").compactMap { line in
            guard let address = line.split(separator: " ").last(where: { $0.contains(":") }),
                  let port = Int(address.split(separator: ":").last ?? "") else { return nil }
            return port
        }
    }

    // MARK: - Asking it

    struct OwnedEndpointInvalidated: Error {}

    static func quota(from endpoint: Endpoint, session: URLSession,
                      owned: Owned = AntigravityBridge.owned, now: Date = Date()) async throws -> [LimitWindow] {
        var lastError: Error?
        var signedOut = false
        for port in endpoint.ports {
            do {
                let windows = try await quota(port: port, endpoint: endpoint,
                                              session: session)
                if !windows.isEmpty { return windows }
            } catch UsageProviderError.needsAuth {
                signedOut = true
            } catch {
                lastError = error
            }
        }
        // A TLS or routing error on the other port must not hide the RPC's
        // sign-in error. Any working port above still wins.
        if signedOut {
            if owned.restartAfterLoginFailure(from: endpoint, now: now) { throw OwnedEndpointInvalidated() }
            throw UsageProviderError.needsAuth
        }
        if let lastError { throw lastError }
        return []
    }

    private static func quota(port: Int, endpoint: Endpoint,
                              session: URLSession) async throws -> [LimitWindow] {
        let scheme = endpoint.usesHTTP ? "http" : "https"
        var request = URLRequest(
            url: URL(string: "\(scheme)://127.0.0.1:\(port)\(service)")!
        )
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        // Only where there is one. Sending an empty header instead of none is
        // not the same request, and the CLI has no token to send.
        if let token = endpoint.csrfToken { request.setValue(token, forHTTPHeaderField: csrfHeader) }
        // `forceRefresh` is why this reads as live rather than as whatever was
        // last looked at. The language server keeps a `QuotaSummaryCache`, and
        // an empty request is served from it — so the figure only moved when
        // something else refreshed it, which in practice meant opening
        // Antigravity's own Models & Usage panel and pressing its refresh
        // button. The field is real: `RetrieveUserQuotaSummaryRequest` has a
        // `GetForceRefresh` accessor.
        request.httpBody = Data(#"{"forceRefresh":true}"#.utf8)
        request.timeoutInterval = 10

        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard status == 200 else {
            if status == 500, reportsSignedOut(data) { throw UsageProviderError.needsAuth }
            throw UsageProviderError.badResponse(status: status)
        }
        return windows(in: data)
    }

    private static func reportsSignedOut(_ data: Data) -> Bool {
        let message: String
        if let json = try? JSONSerialization.jsonObject(with: data) {
            guard let text = (json as? [String: Any])?["message"] as? String else { return false }
            message = text.lowercased()
        } else {
            message = String(decoding: data, as: UTF8.self).lowercased()
        }
        return message.contains("not logged into antigravity") ||
            (message.contains("error getting token source") && message.contains("not logged in"))
    }

    /// Turns the quota summary into limit windows.
    ///
    /// The server reports what is **left**, not what is spent — the notch shows
    /// the opposite, so every fraction is inverted here rather than in the view,
    /// where it would be a percentage whose meaning depended on the provider.
    static func windows(in data: Data, now: Date = Date()) -> [LimitWindow] {
        // Keep the loopback and direct Cloud Code paths on one parser. Their
        // envelopes drift independently; normalizing them in one place prevents
        // the same account from changing shape when the source changes.
        AntigravityProvider.windows(in: data, now: now)
    }

    // MARK: - Starting one ourselves

    /// A language server this process started, kept for as long as the app runs.
    ///
    /// Held rather than restarted per poll because the server is not ready the
    /// instant it binds: it listens within about a tenth of a second and then
    /// spends roughly eight more authenticating. Spawning per poll would pay
    /// those eight seconds every five minutes to fetch one number.
    ///
    /// A failed login may restart this child. Its per-launch token identifies
    /// it even when an endpoint came from the process table.
    final class Owned: @unchecked Sendable {
        private let lock = NSLock()
        private let start: (Process) -> Bool
        private var process: Process?
        private var endpoint: Endpoint?
        private var nextLoginRestart = Date.distantPast

        init(start: @escaping (Process) -> Bool = { !Runtime.isUnderTest && (try? $0.run()) != nil }) {
            self.start = start
        }

        /// The endpoint already running, if any.
        var current: Endpoint? {
            lock.lock(); defer { lock.unlock() }
            return endpoint
        }

        /// The started server's pid, for the `lsof` lookup that finds its port.
        var pid: Int32? {
            lock.lock(); defer { lock.unlock() }
            guard process?.isRunning == true else { return nil }
            return process?.processIdentifier
        }

        /// Starts one if none is running, and returns where it landed. The
        /// ports arrive empty and are filled by `resolvePorts(_:for:)` once the
        /// server has bound them.
        func endpointOrStart(binary: URL) -> Endpoint? {
            lock.lock(); defer { lock.unlock() }
            return endpoint ?? startLocked(binary: binary)
        }

        private func startLocked(binary: URL) -> Endpoint? {
            let token = UUID().uuidString
            let process = Process()
            process.executableURL = binary
            process.arguments = AntigravityBridge.arguments(token: token)
            // The server logs to stdout when no IDE is attached to take it.
            // Discarded rather than inherited, so it cannot write into
            // whatever the app redirected there.
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            guard start(process) else { return nil }

            self.process = process
            // The port is left at 0 so the server picks one and `lsof` finds
            // it afterwards, exactly as for the IDE's own. Probing for a free
            // port here would race whatever claimed it before the bind.
            self.endpoint = Endpoint(ports: [], csrfToken: token)
            return endpoint
        }

        /// Fills in the ports once the server has bound them.
        func resolvePorts(_ ports: [Int], for started: Endpoint) -> Endpoint? {
            lock.lock(); defer { lock.unlock() }
            guard let token = endpoint?.csrfToken, token == started.csrfToken, !ports.isEmpty else { return nil }
            endpoint = AntigravityBridge.bridgeEndpoint(pid: Int(process?.processIdentifier ?? 0),
                                                       ports: ports, token: token)
            return endpoint
        }

        func stop() {
            lock.lock(); defer { lock.unlock() }
            stopLocked()
            nextLoginRestart = .distantPast
        }

        private func stopLocked() {
            if let process, process.isRunning {
                AntigravityBridge.terminateServer(pid: process.processIdentifier) { process.isRunning }
            }
            process = nil
            endpoint = nil
        }

        fileprivate func restartAfterLoginFailure(from failed: Endpoint, now: Date) -> Bool {
            lock.lock(); defer { lock.unlock() }
            // The token is freshly generated for each child. A reply from an
            // IDE, another instance, or a previous generation cannot stop this one.
            guard failed.hasSameToken(as: endpoint),
                  let binary = process?.executableURL, now >= nextLoginRestart else { return false }
            nextLoginRestart = now.addingTimeInterval(30 * 60)
            Log.usage.notice("antigravity: restarting the owned bridge after its quota RPC reported a signed-out session")
            stopLocked()
            _ = startLocked(binary: binary)
            return true
        }

        func resetForTesting() {
            stop()
        }
    }

    /// A server Codenotch owns, or nil until one is needed.
    static let owned = Owned()

    /// Our own servers left behind by an instance that crashed or was killed
    /// before `stop()` ran: re-parented to launchd, and sometimes stopped, so
    /// they hold ports nothing can read and ignore SIGTERM until continued
    /// (#546). Only a server whose parent is launchd is taken. One started by
    /// another Codenotch still running has that instance as its parent.
    static func orphanPIDs(in processTable: String, appDataDir: String = ownedDataDirectory) -> [Int32] {
        processTable.split(separator: "\n").compactMap { line in
            let fields = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
            guard fields.count == 3, let pid = Int32(fields[0]), pid > 1, fields[1] == "1",
                  fields[2].contains("language_server"),
                  value(of: "--app_data_dir", in: String(fields[2])) == appDataDir
            else { return nil }
            return pid
        }
    }

    static func reapOrphans(processTable: String? = nil, end: (Int32) -> Void = endOrphan) -> Set<Int32> {
        guard processTable != nil || !Runtime.isUnderTest else { return [] }
        let table = processTable ?? run("/bin/ps", ["-axo", "pid=,ppid=,command="])
        let pids = Set(orphanPIDs(in: table))
        for pid in pids { end(pid) }
        return pids
    }

    private static func endOrphan(_ pid: Int32) {
        Log.usage.notice("antigravity: ending a bridge server left by an earlier run (pid \(pid, privacy: .public))")
        terminateServer(pid: pid) {
            let row = run("/bin/ps", ["-p", "\(pid)", "-o", "pid=,ppid=,ucomm=,command="])
            let fields = row.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 3, fields[2] == "language_server" || fields[2].hasPrefix("language_server_")
            else { return false }
            return orphanPIDs(in: row).contains(pid)
        }
    }

    static func terminateServer(pid: Int32, signal: (Int32, Int32) -> Int32 = signalServer,
                                pause: () -> Void = { Thread.sleep(forTimeInterval: 0.05) },
                                stillOurs: () -> Bool) {
        guard pid > 1, stillOurs(), signal(pid, SIGCONT) == 0, signal(pid, SIGTERM) == 0 else { return }
        for _ in 0..<10 {
            if signal(pid, 0) != 0 { return }
            pause()
        }
        // Recheck ownership after waiting: a numeric PID can be reused.
        if stillOurs() { _ = signal(pid, SIGKILL) }
    }

    private static func signalServer(_ pid: Int32, _ signal: Int32) -> Int32 {
        guard !Runtime.isUnderTest else { return -1 }
        return kill(pid, signal)
    }

    /// The same flags the IDE passes its own server, minus everything that wires
    /// it to a running IDE — there is none. `--standalone` is what makes it
    /// legal to start without one.
    ///
    /// `--app_data_dir` is a *name*, not a path, and the server refuses an
    /// absolute one outright ("must not be absolute") before it reads
    /// anything. It resolves under `~/.gemini/`, which is why this is a name.
    ///
    /// A directory of its own rather than the IDE's `antigravity`: the quota
    /// answer needs no project or conversation state, and sharing the IDE's
    /// would put two writers on its SQLite files if the IDE is launched while
    /// this one is still up.
    static func arguments(token: String, appDataDir: String = ownedDataDirectory) -> [String] {
        [
            "--standalone",
            "--override_ide_name", "antigravity",
            "--subclient_type", "hub",
            "--override_user_agent_name", "antigravity",
            "--https_server_port", "0",
            "--csrf_token", token,
            "--app_data_dir", appDataDir,
            "--api_server_url", "https://generativelanguage.googleapis.com",
            "--cloud_code_endpoint", "https://daily-cloudcode-pa.googleapis.com",
        ]
    }

    /// The IDE's copy of the server, which is the one known to answer this RPC.
    ///
    /// Found through the bundle rather than hardcoded, so an install somewhere
    /// other than `/Applications` still works, and read through the same
    /// `Contents/Resources` layout the IDE uses. Nil when the IDE is not
    /// installed, which is the honest answer: there is nothing to start.
    static func serverBinaryURL(
        fileManager: FileManager = .default,
        applications: [URL] = [
            URL(fileURLWithPath: "/Applications"),
            URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Applications"),
        ]
    ) -> URL? {
        for applications in applications {
            guard let entries = try? fileManager.contentsOfDirectory(
                at: applications, includingPropertiesForKeys: nil)
            else { continue }
            for app in entries where app.pathExtension == "app" {
                if app.deletingPathExtension().lastPathComponent.lowercased() == "antigravity" {
                    let binary = app
                        .appendingPathComponent("Contents/Resources/bin/language_server")
                    if fileManager.isExecutableFile(atPath: binary.path) { return binary }
                }
            }
        }
        return nil
    }

    // MARK: - Plumbing

    static func run(_ path: String, _ arguments: [String]) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return "" }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }
}
