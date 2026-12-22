import SwiftUI
import UniformTypeIdentifiers

/// Runs an app you don't trust in a cage, using Apple's own sandbox (sandbox-exec), so no entitlement is needed.
/// The app gets a fake home stocked with trash passwords, cookies, keys and wallets. Your real home and drives,
/// the keychain, ssh-agent, Apple Events and password-prompt tools are walled off. Its internet can be cut, real, Tor,
/// or a fake one (see FakeInternet) that answers every web request and shows you what the app asked for and tried to send.
/// Each trash file's last-access time is set to the year 2000; when the app reads one, macOS moves it to now,
/// which is how Deadfall knows what the app went for without root. Every wall is tagged, so the kernel's reports of
/// what it stopped can be picked out of the system log and listed under the app.
@Observable @MainActor
final class Cage {
    struct Bait { let label: String; let path: String }
    nonisolated static let bait: [Bait] = [
        .init(label: "Chrome passwords", path: "Library/Application Support/Google/Chrome/Default/Login Data"),
        .init(label: "Chrome cookies", path: "Library/Application Support/Google/Chrome/Default/Cookies"),
        .init(label: "Chrome encryption key", path: "Library/Application Support/Google/Chrome/Local State"),
        .init(label: "Brave passwords", path: "Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data"),
        .init(label: "Firefox passwords", path: "Library/Application Support/Firefox/Profiles/x1d7.default-release/logins.json"),
        .init(label: "Firefox key", path: "Library/Application Support/Firefox/Profiles/x1d7.default-release/key4.db"),
        .init(label: "Safari cookies", path: "Library/Cookies/Cookies.binarycookies"),
        .init(label: "login keychain", path: "Library/Keychains/login.keychain-db"),
        .init(label: "MetaMask wallet", path: "Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log"),
        .init(label: "Exodus wallet", path: "Library/Application Support/Exodus/exodus.wallet/seed.seco"),
        .init(label: "Electrum wallet", path: ".electrum/wallets/default_wallet"),
        .init(label: "Telegram session", path: "Library/Application Support/Telegram Desktop/tdata/key_datas"),
        .init(label: "Discord token", path: "Library/Application Support/discord/Local Storage/leveldb/000003.log"),
        .init(label: "Apple Notes", path: "Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"),
        .init(label: "SSH key", path: ".ssh/id_rsa"),
        .init(label: "AWS keys", path: ".aws/credentials"),
    ]
    /// Tools infostealers drive: keychain reads, password checks, fake prompts, persistence, escaping via another app, sudo.
    nonisolated static let blockedTools = ["/usr/bin/security", "/usr/bin/dscl", "/usr/bin/osascript", "/bin/launchctl",
                               "/usr/bin/open", "/usr/bin/sudo", "/usr/libexec/security_authtrampoline"]
    /// Spotlight skips folders named *.noindex. Anywhere else it reads new files within a second,
    /// which would look like the caged app taking the trash.
    nonisolated static let root = Paths.support.appending(path: "Cage.noindex")

    enum Internet: String, CaseIterable, Identifiable {
        case fake, cut, tor, real
        var id: String { rawValue }
        var title: String {
            switch self { case .fake: "Fake internet"; case .cut: "No internet"; case .tor: "Through Tor"; case .real: "Real internet" }
        }
        var detail: String {
            switch self {
            case .fake: "Every web request gets a harmless made-up answer and is listed here, with what the app tried to send. Nothing leaves this Mac."
            case .cut: "The sandbox blocks every connection the app makes itself, and it can't look up a web address."
            case .tor: "The app's traffic really leaves this Mac, through Tor, and every request is listed here. Sites see a Tor address, not yours. Secure (https) traffic stays encrypted; plain http can be read by the Tor relay it leaves from. .onion sites work. Most Mac apps ignore proxy settings, so in this mode and the fake one they get no internet at all; it works for scripts and command-line tools."
            case .real: "For apps that must go online. Whatever it sends really leaves this Mac, though your real home, keychain and keys stay walled off."
            }
        }
    }

    struct Session: Identifiable {
        let id: UUID
        let target: URL
        let home: URL
        let pid: pid_t
        let internet: Internet
        let fake: FakeInternet?
        let watch: Process?                     // follows what the walls stop
        var running = true
        var taken: [String] = []
        var requests: [FakeInternet.Request] = []
        var blocked: [Blocked] = []
        var alarming: Bool { !taken.isEmpty || blocked.contains { $0.serious } }
        var name: String { target.deletingPathExtension().lastPathComponent }
    }

    /// Something the walls stopped, in plain words, and how many times.
    struct Blocked: Equatable, Sendable { let what: String; var count = 1; var serious = false }

    var sessions: [Session] = []
    var problem: String?
    var internet = Internet(rawValue: UserDefaults.standard.string(forKey: "cageInternet") ?? "")
        ?? (UserDefaults.standard.object(forKey: "cageOffline") as? Bool == false ? .real : .fake) {
        didSet {
            UserDefaults.standard.set(internet.rawValue, forKey: "cageInternet")
            if internet == .tor { Tor.shared.start() }
        }
    }
    /// INetSim's web service as host:port, if one runs (in a VM or container). Empty: Deadfall answers itself.
    var inetsim = UserDefaults.standard.string(forKey: "inetsimAddress") ?? "" {
        didSet { UserDefaults.standard.set(inetsim, forKey: "inetsimAddress") }
    }
    var caught: Int { sessions.filter(\.alarming).count }
    private var timer: Timer?

    init() {
        try? FileManager.default.removeItem(at: Paths.support.appending(path: "Cage"))     // before .noindex
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in Task { @MainActor in self?.tick() } }
        // Limit: a crash skips this; tor still exits by itself, but an idle `log stream` and the caged apps live on.
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.endAll()
                Tor.shared.stop()
            }
        }
    }

    /// Ends every caged app still running, everything it started, and what follows it. As Deadfall quits: a caged app
    /// left behind would carry on with no one listing what it does, and its proxy gone.
    func endAll() {
        for s in sessions {
            if s.running { killpg(s.pid, SIGKILL) }         // only while running: a finished group's number can be reused
            s.watch?.terminate()
        }
    }

    @discardableResult
    func open(_ target: URL, arguments: [String] = [], internet override: Internet? = nil) -> UUID? {
        problem = nil
        let id = UUID(), mode = override ?? internet
        if mode == .fake, !inetsim.isEmpty, FakeInternet.endpoint(inetsim) == nil {
            problem = "“\(inetsim)” isn't an address Deadfall can use for INetSim. Write it as host:port, like 127.0.0.1:8080."
            return nil
        }
        var socks: FakeInternet.Socks?
        if mode == .tor {
            guard case .ready(let port, let own) = Tor.shared.state else { problem = Tor.shared.notReady; Tor.shared.start(); return nil }
            // A Tor that isn't Deadfall's could have quit since, and something else taken its port.
            if !own, !Tor.vouched(port) { Tor.shared.stop(); problem = Tor.impostor(port); return nil }
            socks = .init(port: port, password: UUID().uuidString)          // its own password, so its own Tor circuits
        }
        var fake: FakeInternet?
        if mode == .fake || mode == .tor {
            fake = FakeInternet.start(inetsim: mode == .fake && !inetsim.isEmpty ? inetsim : nil, tor: socks) { [weak self] r in
                Task { @MainActor in self?.heard(r, in: id) }
            }
            guard fake != nil else { problem = "The \(mode == .tor ? "way out to Tor" : "fake internet") didn't start, so the app wasn't opened."; return nil }
        }
        var watch: Process?
        do {
            let home = try Self.makeHome()
            watch = Self.watch(home.lastPathComponent) { [weak self] b in Task { @MainActor in self?.noticed(b, in: id) } }
            let (pid, _) = try Self.launch(target, arguments: arguments, internet: mode, proxy: fake?.port, home: home)
            sessions.insert(Session(id: id, target: target, home: home, pid: pid, internet: mode, fake: fake, watch: watch), at: 0)
            return id
        } catch { fake?.stop(); watch?.terminate(); problem = error.localizedDescription; return nil }
    }

    private func heard(_ r: FakeInternet.Request, in id: UUID) {
        guard let i = sessions.firstIndex(where: { $0.id == id }) else { return }
        let firstUpload = !r.sent.isEmpty && !sessions[i].requests.contains { !$0.sent.isEmpty }
        sessions[i].requests.append(r)
        guard firstUpload else { return }
        let s = sessions[i], size = r.sent.count.formatted(.byteCount(style: .file))
        if s.internet == .tor {
            notify("\(s.name) sent \(size) out through Tor", "It's in Deadfall's cage. It went to \(r.host), which saw Tor, not you. Open Deadfall to see what it sent.")
        } else {
            notify("\(s.name) tried to send something to \(r.host)",
                   "It's in Deadfall's cage, so it reached a fake internet. Nothing left this Mac. Open Deadfall to see what it sent.")
        }
        Integrations.shared.report(.init(title: s.internet == .tor ? "\(s.name) sent \(size) to \(r.host) through Tor" : "\(s.name) tried to send \(size) to \(r.host)",
                                         detail: s.internet == .tor ? "Caught in Deadfall's cage. It sent \(size) out through Tor; Deadfall kept a copy."
                                                                    : "Caught in Deadfall's cage. It reached a fake internet; nothing left the Mac.",
                                         program: Self.command(for: s.target)?.last ?? s.target.path,
                                         rule: "cage-upload", severity: "high", action: "caged"))
    }

    /// Adds what the walls stopped to the app's list. The first try at your keychain or SSH keys is reported, once per app.
    private func noticed(_ b: Blocked, in id: UUID) {
        guard let i = sessions.firstIndex(where: { $0.id == id }) else { return }
        if let j = sessions[i].blocked.firstIndex(where: { $0.what == b.what }) { sessions[i].blocked[j].count += b.count; return }
        let first = b.serious && !sessions[i].blocked.contains { $0.serious }
        sessions[i].blocked.append(b)
        guard first, !Drill.itself(sessions[i].target.path) else { return }
        let s = sessions[i]
        notify("\(s.name) tried to \(b.what)", "It's in Deadfall's cage, and the walls stopped it.")
        Integrations.shared.report(.init(title: "\(s.name) tried to \(b.what)", detail: "Caught in Deadfall's cage. The walls stopped it.",
                                         program: Self.command(for: s.target)?.last ?? s.target.path,
                                         rule: "cage-blocked", severity: "high", action: "caged"))
        Telemetry.shared.caught("cage-blocked", once: s.id.uuidString)          // one app in the cage counts once
    }

    /// Ends the app and everything it started, and its way out: something that slipped out of its process group
    /// finds the proxy gone.
    func stop(_ s: Session) {
        killpg(s.pid, SIGKILL)
        s.fake?.stop()
        s.watch?.terminate()
    }

    func dismiss(_ s: Session) {
        stop(s)
        try? FileManager.default.removeItem(at: s.home)
        sessions.removeAll { $0.id == s.id }
    }

    private func tick() {
        for i in sessions.indices {
            let s = sessions[i]
            waitpid(s.pid, nil, WNOHANG)                       // reap the leader; its children may live on
            sessions[i].running = killpg(s.pid, 0) == 0
            for label in Self.taken(home: s.home) where !s.taken.contains(label) {
                sessions[i].taken.append(label)
                if Drill.itself(s.target.path) { continue }         // listed for its step, not alerted or reported
                notify("\(s.name) went for your \(label)", "It's in Deadfall's cage, so it got a trash file. Your real one was walled off.")
                Integrations.shared.report(.init(title: "\(s.name) went for your \(label)",
                                                 detail: "Caught in Deadfall's cage. It got a trash file; the real one was walled off.",
                                                 program: Self.command(for: s.target)?.last ?? s.target.path,
                                                 rule: "cage-bait", severity: "high", action: "caged"))
                Telemetry.shared.caught("cage-bait", once: s.id.uuidString)
            }
        }
        if internet != .tor, !sessions.contains(where: { $0.internet == .tor && $0.running }) { Tor.shared.stop() }
    }

    // MARK: Building the cage

    enum Failure: LocalizedError {
        case notRunnable(String)
        var errorDescription: String? {
            switch self { case .notRunnable(let n): "\(n) isn't an app, a program or a script Deadfall can run." }
        }
    }

    /// Starts `target` caged, in its own process group so Stop can end everything it spawned.
    /// With `proxy`, the app's only way out is Deadfall's proxy on that local port (the fake internet, or Tor).
    /// `home` is a fresh cage home from makeHome(), when the caller needs its name first; it's removed if the app doesn't start.
    nonisolated static func launch(_ target: URL, arguments: [String] = [], internet: Internet, proxy: UInt16? = nil, home: URL? = nil) throws -> (pid_t, URL) {
        let home = try home ?? makeHome()
        do {
            guard let argv = command(for: target) else { throw Failure.notRunnable(target.lastPathComponent) }
            // Only what programs need to run: none of Deadfall's own settings, tokens or ssh-agent socket.
            var env = ProcessInfo.processInfo.environment.filter { ["PATH", "LANG", "TERM", "USER", "LOGNAME", "SHELL"].contains($0.key) || $0.key.hasPrefix("LC_") }
            env["HOME"] = home.path
            env["CFFIXED_USER_HOME"] = home.path                  // Foundation's NSHomeDirectory follows this
            env["TMPDIR"] = home.appending(path: "tmp").path + "/"
            if let proxy {                                        // curl reads only the lower-case http_proxy
                for k in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] { env[k] = "http://127.0.0.1:\(proxy)" }
            }
            let args = ["/usr/bin/sandbox-exec", "-p", profile(home: home, target: target, internet: internet, proxy: proxy)] + argv + arguments
            return (try spawnGroup(args, env: env, cwd: home.path), home)       // start inside the cage
        } catch { try? FileManager.default.removeItem(at: home); throw error }
    }

    nonisolated static func command(for target: URL) -> [String]? {
        if target.pathExtension == "app" { return Bundle(url: target)?.executableURL.map { [$0.path] } }
        switch target.pathExtension.lowercased() {
        case "sh", "command", "zsh", "bash": return ["/bin/sh", target.path]
        case "py": return ["/usr/bin/python3", target.path]
        default: return FileManager.default.isExecutableFile(atPath: target.path) ? [target.path] : nil
        }
    }

    /// The sandbox profile. Later rules win, so the walls go up first and the openings after.
    /// Every path is quoted for the profile language: a file name is chosen by whoever made the app,
    /// and an unescaped quote in it could rewrite the rules. Every wall carries the home's name, so the kernel's
    /// report of what it stopped can be found in the log (see watch).
    nonisolated static func profile(home: URL, target: URL, internet: Internet, proxy: UInt16? = nil) -> String {
        func q(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
        let tag = "(with message \(q("deadfall-" + home.lastPathComponent)))"
        var rules = [
            "(version 1)",
            "(allow default)",
            // Writes only into its own throwaway home: nothing planted where you'd run it later, such as a tool in
            // /opt/homebrew/bin, an app in /Applications or a script in /tmp or /Users/Shared.
            // /dev for terminals and /dev/null; /private/var/folders for the per-user caches every framework writes.
            "(deny file-write* (subpath \"/\") \(tag))",
            "(allow file-write* (subpath \"/dev\") (subpath \"/private/var/folders\"))",
            "(deny file-read* file-write* (subpath \(q(real(Paths.home.path)))) (subpath \"/Volumes\") (subpath \"/Library/Application Support/Deadfall\") \(tag))",
            "(allow file-read* file-write* (subpath \(q(real(home.path)))))",
            "(allow file-read* (subpath \(q(real(target.path)))))",
            "(deny process-exec \(blockedTools.map { "(literal \(q($0)))" }.joined(separator: " ")) \(tag))",
            // Nothing it wrote runs: a copy of osascript or dscl in its home would get past the line above.
            "(deny process-exec (subpath \(q(real(home.path)))) \(tag))",
            "(deny mach-lookup (global-name \"com.apple.SecurityServer\") \(tag))",    // the keychain
            "(deny mach-lookup (global-name \"com.apple.system.opendirectoryd.api\") \(tag))",   // checking your password, as dscl -authonly does
            "(deny appleevent-send \(tag))",                                            // no driving Finder or Terminal
            "(deny lsopen \(tag))",                                                     // no app or document opened outside the cage
            "(deny job-creation \(tag))",                                               // no launchd job, which would run outside it
            // No signal to anything outside the cage: not your programs, nor the log watch that hears what the walls stop.
            "(deny signal \(tag))",
            "(allow signal (target same-sandbox))",
            // No other program's socket (ssh-agent's, Docker's, an editor's): only the system log's, and its own.
            "(deny network-outbound (remote unix-socket) \(tag))",
            "(allow network-outbound (literal \"/private/var/run/syslog\") (subpath \(q(real(home.path)))))",
        ]
        // Limit: macOS's settings service (cfprefsd) writes preferences for it outside the cage, its own and other apps',
        // and sandbox-exec can't stop that: neither user-preference-write nor its mach-lookup does.
        if internet == .real {
            rules.append("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))")   // looking up names, the libc way
        } else {
            rules += ["(deny network-outbound (remote ip) \(tag))",
                      // Network.framework's name lookups, and downloads macOS's background service would make for it
                      "(deny mach-lookup (global-name \"com.apple.dnssd.service\") (global-name \"com.apple.nsurlsessiond\") \(tag))"]
        }
        if internet == .fake || internet == .tor, let proxy { rules.append("(allow network-outbound (remote ip \"localhost:\(proxy)\"))") }
        return rules.joined(separator: "\n")
    }

    /// Follows the kernel's reports of what this cage's walls stopped (its rules carry `tag`), in plain words.
    nonisolated static func watch(_ tag: String, _ found: @escaping @Sendable (Blocked) -> Void) -> Process? {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = ["stream", "--style", "ndjson", "--predicate", "sender == \"Sandbox\" AND eventMessage CONTAINS \"deadfall-\(tag)\""]
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let listening = DispatchSemaphore(value: 0)
        _ = Task.detached {
            for try await line in out.fileHandleForReading.bytes.lines {
                if line.contains("deadfall-\(tag)-ready") { listening.signal(); continue }
                if let b = Cage.blocked(line) { found(b) }
            }
        }
        // log says it's streaming up to 0.2 s before it is, when macOS has to start its log service first, and what the walls
        // stop until then is lost. So a wall of Deadfall's own is run into until its report comes back.
        // Limit: blocks the caller up to 2 s so the app's first tries aren't missed; usually ~100 ms. Launch on that signal if it ever drags.
        let wall = "(version 1)(allow default)(deny file-read* (literal \"/private/etc/hosts\") (with message \"deadfall-\(tag)-ready\"))"
        let end = Date().addingTimeInterval(2)
        repeat {
            if let probe = try? spawnGroup(["/usr/bin/sandbox-exec", "-p", wall, "/bin/test", "-r", "/etc/hosts"]) { waitpid(probe, nil, 0) }
        } while listening.wait(timeout: .now() + 0.1) == .timedOut && Date() < end
        return p
    }

    /// One line from `log stream --style ndjson`: a sandbox report such as
    /// "Sandbox: cat(42) deny(1) file-read-data /Users/you/Library/Keychains/login.keychain-db", or "3 duplicate reports for Sandbox: …".
    nonisolated static func blocked(_ ndjson: String) -> Blocked? {
        guard let o = try? JSONSerialization.jsonObject(with: Data(ndjson.utf8)) as? [String: Any],
              let report = (o["eventMessage"] as? String)?.split(separator: "\n").first,
              let m = report.firstMatch(of: #/^(?:(\d+) duplicate reports? for )?Sandbox: .+?\(\d+\) deny\(\d+\) (\S+) ?(.*)$/#) else { return nil }
        let op = String(m.2), target = String(m.3), home = real(Paths.home.path)
        let path = target == home || target.hasPrefix(home + "/") ? "~" + target.dropFirst(home.count) : target
        let what: String
        switch op {
        case _ where target.contains("/com.apple.launchd."): what = "use your SSH keys"           // ssh-agent's socket
        case _ where target == "/private/var/run/mDNSResponder" || target == "com.apple.dnssd.service": what = "look up a web address"
        case "mach-lookup" where target == "com.apple.SecurityServer": what = "open your keychain"
        case "mach-lookup" where target == "com.apple.system.opendirectoryd.api": what = "check your password"
        case "mach-lookup" where target == "com.apple.nsurlsessiond": what = "download through macOS"
        case "network-outbound" where target.hasPrefix("/"): what = "talk to " + path
        case "signal": what = "stop or signal another program"
        case "network-outbound" where target.hasPrefix("remote:"):
            let to = target.dropFirst(7)
            what = to.hasPrefix("*:") ? "connect to a server directly (port \(to.dropFirst(2)))" : "connect to \(to) directly"
        case _ where op.hasPrefix("process-exec"): what = "run " + (target as NSString).lastPathComponent
        case "file-read-metadata" where path == "~": return nil     // nearly every program peeks at the home folder as it starts
        case _ where op.hasPrefix("file-read"): what = "read " + path
        case _ where op.hasPrefix("file-write"): what = "change " + path
        case "appleevent-send": what = "control another app"
        case "lsopen": what = "open another app or document"
        case "job-creation": what = "start a background job"
        default: what = target.isEmpty ? op : op + " " + target
        }
        let serious = ["open your keychain", "use your SSH keys", "start a background job", "check your password"].contains(what) || path.hasPrefix("~/Library/Keychains") || path.hasPrefix("~/.ssh")
        return Blocked(what: what, count: m.1.flatMap { Int($0) } ?? 1, serious: serious)
    }

    /// The path as the kernel sees it (/var is really /private/var); the sandbox matches real paths.
    nonisolated static func real(_ path: String) -> String {
        guard let p = realpath(path, nil) else { return path }
        defer { free(p) }
        return String(cString: p)
    }

    nonisolated static let planted: Int = 946_684_800       // 2000-01-01, the trash files' last-access time

    nonisolated static func makeHome() throws -> URL {
        let fm = FileManager.default
        let home = root.appending(path: UUID().uuidString)
        try fm.createDirectory(at: home.appending(path: "tmp"), withIntermediateDirectories: true)
        for b in bait {
            let url = home.appending(path: b.path)
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data((0..<48).map { _ in UInt8.random(in: 0...255) }).base64EncodedData().write(to: url)
            var times = [timespec(tv_sec: planted, tv_nsec: 0), timespec(tv_sec: 0, tv_nsec: Int(UTIME_NOW))]
            utimensat(AT_FDCWD, url.path, &times, 0)
        }
        return home
    }

    /// Trash files read since they were planted.
    nonisolated static func taken(home: URL) -> [String] {
        bait.filter { b in
            var st = stat()
            return stat(home.appending(path: b.path).path, &st) == 0 && st.st_atimespec.tv_sec > planted
        }.map(\.label)
    }
}

// MARK: - View

struct CageView: View {
    @Environment(AppModel.self) private var model
    @State private var choosing = false
    @State private var dropping = false

    var body: some View {
        @Bindable var cage = model.cage
        Page(title: cage.caught > 0 ? "A caged app went for the trash." : "Open sketchy apps in a cage.",
             subtitle: "The app runs in a fake home stocked with trash passwords, cookies, keys and wallets. Your real files, keychain and drives are walled off.") {
            HStack(spacing: 22) {
                Seal(tone: .ink, size: 120) { Image(systemName: "lock.app.dashed").font(.system(size: 44, weight: .bold)) }
                VStack(alignment: .leading, spacing: 10) {
                    Text("Drop an app or a script here to open it caged.").font(.headline)
                    Button { choosing = true } label: { Label("Choose…", systemImage: "folder.fill") }
                        .buttonStyle(.inked).controlSize(.large)
                    Picker("Its internet", selection: $cage.internet.locked()) {
                        ForEach(Cage.Internet.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented).fixedSize()
                    Text(cage.internet.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if cage.internet == .tor {
                        Label(Tor.shared.status, systemImage: "network.badge.shield.half.filled").font(.callout).foregroundStyle(torTint)
                    }
                    if cage.internet == .fake {
                        LabeledContent("Answer with INetSim at") {
                            TextField("Deadfall answers itself", text: $cage.inetsim).frame(width: 190).disabled(SettingsLock.shared.locked)
                        }
                        .help("If INetSim runs in a VM or container, give its web service as host:port and it will answer plain web requests instead. Leave empty for Deadfall's own answers.")
                    }
                    if let p = cage.problem { Text(p).foregroundStyle(Palette.ink) }
                }
                Spacer(minLength: 0)
            }
            .padding(22)
            .panel(seed: 7, pressed: dropping)
            .dropDestination(for: URL.self) { urls, _ in
                guard let url = urls.first else { return false }
                cage.open(url); return true
            } isTargeted: { dropping = $0 }
            .fileImporter(isPresented: $choosing, allowedContentTypes: [.applicationBundle, .item]) { result in
                if case .success(let url) = result { cage.open(url) }
            }

            #if DEADFALL_VM && arch(arm64)
            DisposableMacView()
            #endif
            if !cage.sessions.isEmpty {
                SectionTitle(text: "Caged apps", detail: "Anything they started stays in the cage too.")
                Ledger { ForEach(cage.sessions) { row($0) } }
            }

            SectionTitle(text: "What the cage stops", detail: "Reading your real browser passwords, cookies, keychain, wallets, keys and files. Using your SSH keys. Asking for your password with AppleScript, testing it with dscl, or using sudo. Controlling Finder or Terminal. Installing a startup item. Reaching the internet or looking up web addresses, unless you allow it. Each app's row lists what it tried and was stopped.")
            SectionTitle(text: "What the fake internet and Tor see", detail: "Programs that use the web proxy setting, which covers curl, Python, Go and most scripts that steal and upload. Plain web requests are seen in full; for secure ones only the site's name. An app that ignores the proxy can't make connections of its own.")
            SectionTitle(text: "What it can't stop", detail: "Apps you open outside the cage. A fake password window the app draws itself: Deadfall catches the usual kind, a dialog shown by osascript or a script, not one drawn by the app. It can still read files outside your home folder, such as in /Users/Shared and /tmp, and through Tor it could send them out. It can read your clipboard.")
        }
        .onAppear { if cage.internet == .tor { Tor.shared.start() } }
    }

    private var torTint: Color {
        switch Tor.shared.state { case .ready: Palette.ink; case .failed: Palette.rust; default: .secondary }
    }

    private func row(_ s: Cage.Session) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconTile(symbol: s.alarming ? "exclamationmark" : s.running ? "lock.app.dashed" : "checkmark",
                     tone: s.alarming ? .alarm : s.running ? .ink : .calm, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(s.name).font(.headline)
                Text(s.target.path).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Text((s.running ? "Running in the cage" : "Ended") + ", " + s.internet.title.prefix(1).lowercased() + s.internet.title.dropFirst() + ".").font(.caption).foregroundStyle(.tertiary)
                if !s.taken.isEmpty {
                    Text("Went for: \(s.taken.joined(separator: ", ")). It got trash.").font(.callout).foregroundStyle(Palette.rust)
                }
                if !s.blocked.isEmpty {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Tried and was stopped:").font(.callout)
                        ForEach(s.blocked.prefix(8), id: \.what) { b in
                            Text(b.count > 1 ? "\(b.what) (\(b.count) times)" : b.what).font(.caption)
                                .foregroundStyle(b.serious ? Palette.rust : .secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        }
                        if s.blocked.count > 8 { Text("and \(s.blocked.count - 8) more").font(.caption).foregroundStyle(.tertiary) }
                    }
                    .padding(.top, 2)
                }
                if s.fake != nil {
                    if s.requests.isEmpty {
                        Text("No web requests yet.").font(.caption).foregroundStyle(.tertiary)
                    } else {
                        VStack(alignment: .leading, spacing: 5) {
                            ForEach(s.requests.suffix(12)) { request($0) }
                            if s.requests.count > 12 { Text("and \(s.requests.count - 12) earlier").font(.caption).foregroundStyle(.tertiary) }
                        }
                        .padding(.top, 4)
                    }
                }
            }
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 8) {
                if s.running { Button("Stop") { model.cage.stop(s) }.buttonStyle(.outlined) }
                if s.alarming, FileManager.default.fileExists(atPath: s.target.path) {
                    Button("Quarantine app") {
                        let went = s.taken + s.blocked.filter(\.serious).map(\.what)
                        try? model.quarantine.add(Finding(path: s.target.path, name: "Went for \(went.joined(separator: ", ")) in the cage",
                                                          engine: "Cage", severity: .high))
                    }.buttonStyle(.alarm)
                }
                if !s.running { Button("Dismiss") { model.cage.dismiss(s) }.buttonStyle(.outlined) }
            }
        }
        .padding(.vertical, 12)
    }

    private func request(_ r: FakeInternet.Request) -> some View {
        HStack(spacing: 8) {
            Text(r.method).font(.caption.monospaced().weight(.semibold)).fontDesign(.monospaced)
                .foregroundStyle(r.sent.isEmpty ? Color.secondary : Palette.rust).frame(width: 64, alignment: .leading)
            Text(r.url).font(.caption.monospaced()).fontDesign(.monospaced).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer(minLength: 8)
            if !r.sent.isEmpty {
                Text("sent " + r.sent.count.formatted(.byteCount(style: .file))).font(.caption).foregroundStyle(Palette.rust)
                Button("Save…") { save(r) }.buttonStyle(.borderless).font(.caption)
                    .help("Save what the app tried to send, to look at it.")
            }
            if r.answeredBy != "Deadfall" { Text(r.answeredBy).font(.caption).foregroundStyle(.tertiary) }      // INetSim or Tor
        }
    }

    private func save(_ r: FakeInternet.Request) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "sent to \(r.host).bin"
        panel.message = "What the caged app tried to send to \(r.host)."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? r.sent.write(to: url)
    }
}
