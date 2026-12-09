import SwiftUI
import UniformTypeIdentifiers

/// Runs an app you don't trust in a cage, using Apple's own sandbox (sandbox-exec), so no entitlement is needed.
/// The app gets a fake home stocked with trash passwords, cookies, keys and wallets. Your real home and drives,
/// the keychain, Apple Events and password-prompt tools are walled off. Its internet can be cut, real, or a fake one
/// (see FakeInternet) that answers every web request and shows you what the app asked for and tried to send.
/// Each trash file's last-access time is set to the year 2000; when the app reads one, macOS moves it to now,
/// which is how Deadfall knows what the app went for without root.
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
        case fake, cut, real
        var id: String { rawValue }
        var title: String {
            switch self { case .fake: "Fake internet"; case .cut: "No internet"; case .real: "Real internet" }
        }
        var detail: String {
            switch self {
            case .fake: "Every web request gets a harmless made-up answer and is listed here, with what the app tried to send. Nothing leaves this Mac."
            case .cut: "The app can't reach anything, so even trash never leaves this Mac."
            case .real: "For apps that must go online. Whatever it sends really leaves this Mac, though all it can take is trash."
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
        var running = true
        var taken: [String] = []
        var requests: [FakeInternet.Request] = []
        var name: String { target.deletingPathExtension().lastPathComponent }
    }

    var sessions: [Session] = []
    var problem: String?
    var internet = Internet(rawValue: UserDefaults.standard.string(forKey: "cageInternet") ?? "")
        ?? (UserDefaults.standard.object(forKey: "cageOffline") as? Bool == false ? .real : .fake) {
        didSet { UserDefaults.standard.set(internet.rawValue, forKey: "cageInternet") }
    }
    /// INetSim's web service as host:port, if one runs (in a VM or container). Empty: Deadfall answers itself.
    var inetsim = UserDefaults.standard.string(forKey: "inetsimAddress") ?? "" {
        didSet { UserDefaults.standard.set(inetsim, forKey: "inetsimAddress") }
    }
    var caught: Int { sessions.filter { !$0.taken.isEmpty }.count }
    private var timer: Timer?

    init() {
        try? FileManager.default.removeItem(at: Paths.support.appending(path: "Cage"))     // before .noindex
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in Task { @MainActor in self?.tick() } }
    }

    @discardableResult
    func open(_ target: URL, arguments: [String] = []) -> UUID? {
        problem = nil
        let id = UUID(), mode = internet
        if mode == .fake, !inetsim.isEmpty, FakeInternet.endpoint(inetsim) == nil {
            problem = "“\(inetsim)” isn't an address Deadfall can use for INetSim. Write it as host:port, like 127.0.0.1:8080."
            return nil
        }
        var fake: FakeInternet?
        if mode == .fake {
            fake = FakeInternet.start(inetsim: inetsim.isEmpty ? nil : inetsim) { [weak self] r in
                Task { @MainActor in self?.heard(r, in: id) }
            }
            guard fake != nil else { problem = "The fake internet didn't start, so the app wasn't opened."; return nil }
        }
        do {
            let (pid, home) = try Self.launch(target, arguments: arguments, internet: mode, proxy: fake?.port)
            sessions.insert(Session(id: id, target: target, home: home, pid: pid, internet: mode, fake: fake), at: 0)
            return id
        } catch { fake?.stop(); problem = error.localizedDescription; return nil }
    }

    private func heard(_ r: FakeInternet.Request, in id: UUID) {
        guard let i = sessions.firstIndex(where: { $0.id == id }) else { return }
        let firstUpload = !r.sent.isEmpty && !sessions[i].requests.contains { !$0.sent.isEmpty }
        sessions[i].requests.append(r)
        if firstUpload {
            notify("\(sessions[i].name) tried to send something to \(r.host)",
                   "It's in Deadfall's cage, so it reached a fake internet. Nothing left this Mac. Open Deadfall to see what it sent.")
            Integrations.shared.report(.init(title: "\(sessions[i].name) tried to send \(r.sent.count.formatted(.byteCount(style: .file))) to \(r.host)",
                                             detail: "Caught in Deadfall's cage. It reached a fake internet; nothing left the Mac.",
                                             program: Self.command(for: sessions[i].target)?.last ?? sessions[i].target.path,
                                             rule: "cage-upload", severity: "high", action: "caged",
                                             blockable: Self.command(for: sessions[i].target)?.count == 1))   // a script runs as sh: nothing to block
        }
    }

    func stop(_ s: Session) { killpg(s.pid, SIGKILL) }

    func dismiss(_ s: Session) {
        stop(s)
        s.fake?.stop()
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
                notify("\(s.name) went for your \(label)", "It's in Deadfall's cage, so it got a trash file. Your real one was walled off.")
                Integrations.shared.report(.init(title: "\(s.name) went for your \(label)",
                                                 detail: "Caught in Deadfall's cage. It got a trash file; the real one was walled off.",
                                                 program: Self.command(for: s.target)?.last ?? s.target.path,
                                                 rule: "cage-bait", severity: "high", action: "caged",
                                                 blockable: Self.command(for: s.target)?.count == 1))
            }
        }
    }

    // MARK: Building the cage

    enum Failure: LocalizedError {
        case notRunnable(String)
        var errorDescription: String? {
            switch self { case .notRunnable(let n): "\(n) isn't an app, a program or a script Deadfall can run." }
        }
    }

    /// Starts `target` caged, in its own process group so Stop can end everything it spawned.
    /// With `proxy`, the app's only way out is Deadfall's fake internet on that local port.
    nonisolated static func launch(_ target: URL, arguments: [String] = [], internet: Internet, proxy: UInt16? = nil) throws -> (pid_t, URL) {
        guard let argv = command(for: target) else { throw Failure.notRunnable(target.lastPathComponent) }
        let home = try makeHome()
        var env = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("__CF") && !$0.key.hasPrefix("XPC_") }
        env["HOME"] = home.path
        env["CFFIXED_USER_HOME"] = home.path                  // Foundation's NSHomeDirectory follows this
        for k in ["no_proxy", "NO_PROXY"] { env[k] = nil }
        if let proxy {                                        // curl reads only the lower-case http_proxy
            for k in ["http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"] { env[k] = "http://127.0.0.1:\(proxy)" }
        }
        let args = ["/usr/bin/sandbox-exec", "-p", profile(home: home, target: target, internet: internet, proxy: proxy)] + argv + arguments
        do { return (try spawnGroup(args, env: env, cwd: home.path), home) }       // start inside the cage
        catch { try? FileManager.default.removeItem(at: home); throw error }
    }

    nonisolated static func command(for target: URL) -> [String]? {
        if target.pathExtension == "app" { return Bundle(url: target)?.executableURL.map { [$0.path] } }
        switch target.pathExtension.lowercased() {
        case "sh", "command", "zsh", "bash": return ["/bin/sh", target.path]
        case "py": return ["/usr/bin/python3", target.path]
        default: return FileManager.default.isExecutableFile(atPath: target.path) ? [target.path] : nil
        }
    }

    /// The sandbox profile. Later rules win, so the walls go up first and the two openings after.
    /// Every path is quoted for the profile language: a file name is chosen by whoever made the app,
    /// and an unescaped quote in it could rewrite the rules.
    nonisolated static func profile(home: URL, target: URL, internet: Internet, proxy: UInt16? = nil) -> String {
        func q(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
        var rules = [
            "(version 1)",
            "(allow default)",
            "(deny file-read* file-write* (subpath \(q(real(Paths.home.path)))) (subpath \"/Volumes\"))",
            "(allow file-read* file-write* (subpath \(q(real(home.path)))))",
            "(allow file-read* (subpath \(q(real(target.path)))))",
            "(deny process-exec " + blockedTools.map { "(literal \(q($0)))" }.joined(separator: " ") + ")",
            "(deny mach-lookup (global-name \"com.apple.SecurityServer\"))",   // the keychain
            "(deny appleevent-send)",                                           // no driving Finder or Terminal
        ]
        if internet != .real { rules.append("(deny network-outbound (remote ip))") }
        if internet == .fake, let proxy { rules.append("(allow network-outbound (remote ip \"localhost:\(proxy)\"))") }
        return rules.joined(separator: "\n")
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
        try fm.createDirectory(at: home, withIntermediateDirectories: true)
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

    var body: some View {
        @Bindable var cage = model.cage
        Page(title: cage.caught > 0 ? "A caged app went for the trash." : "Open sketchy apps in a cage.",
             subtitle: "The app runs in a fake home stocked with trash passwords, cookies, keys and wallets. Your real files, keychain and drives are walled off.") {
            HStack(spacing: 22) {
                Orb(hue: .cage, size: 120) { Image(systemName: "lock.app.dashed").font(.system(size: 44, weight: .bold)) }
                VStack(alignment: .leading, spacing: 10) {
                    Text("Drop an app or a script here to open it caged.").font(.headline)
                    Button { choosing = true } label: { Label("Choose…", systemImage: "folder.fill") }
                        .buttonStyle(.glassProminent).controlSize(.large)
                    Picker("Its internet", selection: $cage.internet) {
                        ForEach(Cage.Internet.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented).fixedSize()
                    Text(cage.internet.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if cage.internet == .fake {
                        LabeledContent("Answer with INetSim at") {
                            TextField("Deadfall answers itself", text: $cage.inetsim).frame(width: 190)
                        }
                        .help("If INetSim runs in a VM or container, give its web service as host:port and it will answer plain web requests instead. Leave empty for Deadfall's own answers.")
                    }
                    if let p = cage.problem { Text(p).foregroundStyle(Palette.brass) }
                }
                Spacer(minLength: 0)
            }
            .padding(22)
            .glassEffect(.regular.tint(Hue.cage.a.opacity(0.08)), in: .rect(cornerRadius: 28))
            .dropDestination(for: URL.self) { urls, _ in
                guard let url = urls.first else { return false }
                cage.open(url); return true
            }
            .fileImporter(isPresented: $choosing, allowedContentTypes: [.applicationBundle, .item]) { result in
                if case .success(let url) = result { cage.open(url) }
            }

            if !cage.sessions.isEmpty {
                SectionTitle(text: "Caged apps", detail: "Anything they started stays in the cage too.")
                Ledger { ForEach(cage.sessions) { row($0) } }
            }

            SectionTitle(text: "What the cage stops", detail: "Reading your real browser passwords, cookies, keychain, wallets, keys and files. Asking for your password with AppleScript, testing it with dscl, or using sudo. Controlling Finder or Terminal. Installing a startup item. Reaching the real internet, unless you allow it.")
            SectionTitle(text: "What the fake internet sees", detail: "Programs that use the web proxy setting, which covers curl, Python, Go and most scripts that steal and upload. Plain web requests are seen in full; for secure ones it sees only the site's name. An app that ignores the proxy can't get online at all.")
            SectionTitle(text: "What it can't stop", detail: "Apps you open outside the cage, and an app showing its own fake password window: Deadfall's tripwire and behavior rules cover both. It can still read your clipboard and ask macOS to open another app, which runs outside the cage.")
        }
    }

    private func row(_ s: Cage.Session) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconTile(symbol: !s.taken.isEmpty ? "exclamationmark" : s.running ? "lock.app.dashed" : "checkmark",
                     hue: !s.taken.isEmpty ? .bad : s.running ? .cage : .good, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(s.name).font(.headline)
                Text(s.target.path).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Text((s.running ? "Running in the cage" : "Ended") + ", " + s.internet.title.lowercased() + ".").font(.caption).foregroundStyle(.tertiary)
                if !s.taken.isEmpty {
                    Text("Went for: \(s.taken.joined(separator: ", ")). It got trash.").font(.callout).foregroundStyle(Palette.flare)
                }
                if s.internet == .fake {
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
                if s.running { Button("Stop") { model.cage.stop(s) }.buttonStyle(.glass) }
                if !s.taken.isEmpty, FileManager.default.fileExists(atPath: s.target.path) {
                    Button("Quarantine app") {
                        try? model.quarantine.add(Finding(path: s.target.path, name: "Went for \(s.taken.joined(separator: ", ")) in the cage",
                                                          engine: "Cage", severity: .high))
                    }.buttonStyle(.glassProminent).tint(Palette.flare)
                }
                if !s.running { Button("Dismiss") { model.cage.dismiss(s) }.buttonStyle(.glass) }
            }
        }
        .padding(.vertical, 12)
    }

    private func request(_ r: FakeInternet.Request) -> some View {
        HStack(spacing: 8) {
            Text(r.method).font(.caption.monospaced().weight(.semibold))
                .foregroundStyle(r.sent.isEmpty ? Color.secondary : Palette.flare).frame(width: 64, alignment: .leading)
            Text(r.url).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer(minLength: 8)
            if !r.sent.isEmpty {
                Text("sent " + r.sent.count.formatted(.byteCount(style: .file))).font(.caption).foregroundStyle(Palette.flare)
                Button("Save…") { save(r) }.buttonStyle(.borderless).font(.caption)
                    .help("Save what the app tried to send, to look at it. It's only trash from the cage.")
            }
            if r.answeredBy == "INetSim" { Text("INetSim").font(.caption).foregroundStyle(.tertiary) }
        }
    }

    private func save(_ r: FakeInternet.Request) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "sent to \(r.host).bin"
        panel.message = "What the caged app tried to send to \(r.host). It held only trash from the cage."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? r.sent.write(to: url)
    }
}
