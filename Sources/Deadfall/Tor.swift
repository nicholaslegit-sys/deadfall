import Foundation
import Security

/// Tor for the cage's Tor mode. Deadfall runs a private tor from Tor Browser, but only once macOS confirms it is the
/// Tor Project's own signed build. Without Tor Browser it uses a Tor already running on this Mac (port 9050 or 9150), only
/// if it's a program of yours that macOS confirms is the Tor Project's tor: another account's listener can't be checked.
/// It never runs a tor it can't check, such as Homebrew's, which any program running as you could swap out.
@Observable @MainActor
final class Tor {
    static let shared = Tor(dir: Paths.support.appending(path: "Tor"))

    enum State: Equatable { case off, starting(Int), ready(port: UInt16, own: Bool), failed(String) }
    private(set) var state = State.off
    let dir: URL                                  // our empty torrc, and tor's data, kept between runs so it connects faster
    private var process: Process?
    private var port: UInt16?
    private var lastError: String?
    private var stuck = false

    nonisolated static let bundle = "/Applications/Tor Browser.app/Contents"
    nonisolated static let requirement = #"anchor apple generic and certificate leaf[subject.OU] = "MADPSAYN6T""#
    nonisolated static let missing = "Install Tor Browser from torproject.org, or run Tor on port 9050."

    nonisolated static let untrusted = "Tor Browser is here, but its tor didn't pass the Tor Project's signature check, so Deadfall won't run it. Reinstall Tor Browser, or run Tor on port 9050."
    nonisolated static func impostor(_ port: UInt16) -> String {
        "Something takes connections on port \(port) that Deadfall can't confirm is the Tor Project's tor, so Deadfall won't send anything through it. Install Tor Browser, and quit whatever else uses that port."
    }

    init(dir: URL) { self.dir = dir }

    var status: String {
        switch state {
        case .off, .starting(0): "Starting Tor…"
        case .starting(let n): stuck ? "Tor is stuck at \(n)%. Check that this Mac is online and that your network allows Tor." : "Tor is connecting (\(n)%)."
        case .ready(_, own: true): "Tor is ready. Deadfall runs its own copy from Tor Browser."
        case .ready(_, own: false): "Using the Tor already running on this Mac."
        case .failed(let why): why
        }
    }

    /// Why a caged app can't go out yet.
    var notReady: String {
        switch state {
        case .starting(let n) where n > 0: stuck ? "Tor is stuck at \(n)%. Check that this Mac is online and that your network allows Tor." : "Tor is still connecting (\(n)%). Try again in a moment."
        case .failed(let why): why
        default: "Tor is starting. Try again in a moment."
        }
    }

    /// Gets Tor going in the background, unless it's already starting or ready. Connecting takes 10 to 60 seconds.
    func start() {
        switch state { case .starting, .ready: return; default: break }
        state = .starting(0)
        Task {
            let (own, running, vouched) = await Task.detached {
                if Self.trusted() { return (true, UInt16?.none, true) }
                let port = [UInt16(9050), 9150].first(where: Self.listening)
                return (false, port, port.map(Self.vouched) ?? true)
            }.value
            guard state == .starting(0), process == nil else { return }       // stopped, or started again, meanwhile
            if own { launch() }
            else if let running { state = vouched ? .ready(port: running, own: false) : .failed(Self.impostor(running)) }
            else { state = .failed(FileManager.default.fileExists(atPath: Self.bundle + "/MacOS/Tor/tor") ? Self.untrusted : Self.missing) }
        }
    }

    /// Ends Deadfall's own tor (SIGTERM) and forgets any other.
    func stop() {
        guard state != .off else { return }
        process?.terminate()
        process = nil
        port = nil
        lastError = nil
        stuck = false
        state = .off
    }

    private func launch() {
        let fm = FileManager.default, torrc = dir.appending(path: "torrc").path, res = Self.bundle + "/Resources/TorBrowser/Tor/"
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        fm.createFile(atPath: torrc, contents: nil, attributes: [.posixPermissions: 0o600])
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: Self.bundle + "/MacOS/Tor/tor")
        p.arguments = ["-f", torrc, "--defaults-torrc", torrc,          // never ~/.torrc, or defaults from the world-writable /var/tmp
                       "--DataDirectory", dir.appending(path: "data").path,
                       "--SocksPort", "auto ExtendedErrors",               // ExtendedErrors: say why an .onion failed
                       "--GeoIPFile", res + "geoip", "--GeoIPv6File", res + "geoip6",
                       "--Log", "notice stdout",
                       "--__OwningControllerProcess", String(getpid()),    // tor exits within 15 s if Deadfall dies
                       "--ClientOnly", "1", "--AvoidDiskWrites", "1"]
        p.environment = [:]
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { state = .failed("Tor didn't start: \(error.localizedDescription)"); return }
        process = p
        Task.detached { [weak self] in
            do { for try await line in out.fileHandleForReading.bytes.lines { await self?.heard(Tor.event(line), from: p) } } catch {}
            p.waitUntilExit()
            await self?.ended(p)
        }
    }

    private func heard(_ e: Event?, from p: Process) {
        guard p === process, let e else { return }
        switch e {
        case .port(let n): port = n
        case .progress(100): if let port { state = .ready(port: port, own: true) }
        case .progress(let n): stuck = false; state = .starting(n)
        case .error(let why): lastError = why
        case .stuck: stuck = true
        }
    }

    private func ended(_ p: Process) {
        guard p === process else { return }
        process = nil
        state = .failed("Tor stopped. " + (lastError.map { "It said: \($0)" } ?? "It quit with code \(p.terminationStatus)."))
    }

    enum Event: Equatable { case port(UInt16), progress(Int), error(String), stuck }

    /// One line of tor's log: the SOCKS port it opened, how far along connecting it is, or why it gave up.
    nonisolated static func event(_ line: String) -> Event? {
        if let r = line.range(of: "Opened Socks listener connection (ready) on 127.0.0.1:") { return UInt16(line[r.upperBound...]).map(Event.port) }
        if let r = line.range(of: "] Bootstrapped "), let n = Int(line[r.upperBound...].prefix { $0.isNumber }) { return .progress(n) }
        if let r = line.range(of: "[err] ") { return .error(String(line[r.upperBound...])) }
        if line.contains("[warn] Problem bootstrapping") { return .stuck }
        return nil
    }

    /// Tor Browser's tor and the libraries beside it, which it loads, all signed by the Tor Project (team MADPSAYN6T).
    // Limit: checked, then run; something that rewrites Tor Browser (it's yours to write) between the two wins. Copy into Deadfall's folder first if that matters.
    nonisolated static func trusted() -> Bool {
        let folder = bundle + "/MacOS/Tor/"
        var req: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req,
              let files = try? FileManager.default.contentsOfDirectory(atPath: folder), files.contains("tor") else { return false }
        return files.filter { $0 == "tor" || $0.hasSuffix(".dylib") }.allSatisfy { name in
            var code: SecStaticCode?
            return SecStaticCodeCreateWithPath(URL(fileURLWithPath: folder + name) as CFURL, [], &code) == errSecSuccess
                && code.map { SecStaticCodeCheckValidity($0, [], req) == errSecSuccess } == true
        }
    }

    /// Whether the port's listener can be trusted to be Tor: a program of yours listens there, and each one that does is the
    /// Tor Project's signed tor. Without root, lsof lists only your own programs' sockets, so another account's is never trusted.
    nonisolated static func vouched(_ port: UInt16) -> Bool {
        let out = sh("/usr/sbin/lsof", ["-nP", "-a", "-iTCP:\(port)", "-sTCP:LISTEN", "-u", String(getuid()), "-Fp"]).out
        let pids = out.split(separator: "\n").compactMap { $0.hasPrefix("p") ? pid_t($0.dropFirst()) : nil }
        return vouched(paths: pids.map(processPath))
    }
    nonisolated static func vouched(paths: [String]) -> Bool {
        var req: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else { return false }
        return !paths.isEmpty && paths.allSatisfy { path in
            var code: SecStaticCode?
            return !path.isEmpty && SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess
                && code.map { SecStaticCodeCheckValidity($0, [], req) == errSecSuccess } == true
        }
    }

    /// Whether something on this Mac takes connections on 127.0.0.1:port.
    nonisolated static func listening(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 } }
    }
}
