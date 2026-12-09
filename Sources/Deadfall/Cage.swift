import SwiftUI
import UniformTypeIdentifiers

/// Runs an app you don't trust in a cage, using Apple's own sandbox (sandbox-exec), so no entitlement is needed.
/// The app gets a fake home stocked with trash passwords, cookies, keys and wallets. Your real home and drives,
/// the keychain, Apple Events, password-prompt tools and (optionally) the internet are walled off.
/// Each trash file's last-access time is set to the year 2000; when the app reads one, macOS moves it to now,
/// which is how Deadfall knows what the app went for without root.
@Observable @MainActor
final class Cage {
    struct Bait { let label: String; let path: String }
    static let bait: [Bait] = [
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
    static let blockedTools = ["/usr/bin/security", "/usr/bin/dscl", "/usr/bin/osascript", "/bin/launchctl",
                               "/usr/bin/open", "/usr/bin/sudo", "/usr/libexec/security_authtrampoline"]
    static let root = Paths.support.appending(path: "Cage")

    struct Session: Identifiable {
        let id = UUID()
        let target: URL
        let home: URL
        let pid: pid_t
        let offline: Bool
        var running = true
        var taken: [String] = []
        var name: String { target.deletingPathExtension().lastPathComponent }
    }

    var sessions: [Session] = []
    var problem: String?
    var offline = UserDefaults.standard.object(forKey: "cageOffline") as? Bool ?? true {
        didSet { UserDefaults.standard.set(offline, forKey: "cageOffline") }
    }
    var caught: Int { sessions.filter { !$0.taken.isEmpty }.count }
    private var timer: Timer?

    init() {
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in Task { @MainActor in self?.tick() } }
    }

    func open(_ target: URL) {
        problem = nil
        do {
            let (pid, home) = try Self.launch(target, offline: offline)
            sessions.insert(Session(target: target, home: home, pid: pid, offline: offline), at: 0)
        } catch { problem = error.localizedDescription }
    }

    func stop(_ s: Session) { killpg(s.pid, SIGKILL) }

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
                notify("\(s.name) went for your \(label)", "It's in Deadfall's cage, so it got a trash file. Your real one was walled off.")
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
    nonisolated static func launch(_ target: URL, offline: Bool) throws -> (pid_t, URL) {
        guard let argv = command(for: target) else { throw Failure.notRunnable(target.lastPathComponent) }
        let home = try makeHome()
        var env = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("__CF") && !$0.key.hasPrefix("XPC_") }
        env["HOME"] = home.path
        env["CFFIXED_USER_HOME"] = home.path                  // Foundation's NSHomeDirectory follows this
        let args = ["/usr/bin/sandbox-exec", "-p", profile(home: home, target: target, offline: offline)] + argv
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP))
        posix_spawnattr_setpgroup(&attr, 0)
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addchdir_np(&actions, home.path)      // start inside the cage, not in a walled-off folder
        let cArgs = args.map { strdup($0) } + [nil], cEnv = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { (cArgs + cEnv).forEach { free($0) } }
        var pid: pid_t = 0
        let rc = posix_spawn(&pid, args[0], &actions, &attr, cArgs, cEnv)
        guard rc == 0 else { try? FileManager.default.removeItem(at: home); throw POSIXError(POSIXErrorCode(rawValue: rc) ?? .EPERM) }
        return (pid, home)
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
    nonisolated static func profile(home: URL, target: URL, offline: Bool) -> String {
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
        if offline { rules.append("(deny network-outbound (remote ip))") }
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
        fm.createFile(atPath: root.appending(path: ".metadata_never_index").path, contents: nil)   // keep Spotlight from reading the trash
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
                    Toggle("Cut off its internet", isOn: $cage.offline).toggleStyle(.switch).controlSize(.small)
                        .help("With no internet, even trash never leaves this Mac. Turn off for apps that need to go online.")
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

            SectionTitle(text: "What the cage stops", detail: "Reading your real browser passwords, cookies, keychain, wallets, keys and files. Asking for your password with AppleScript, testing it with dscl, or using sudo. Controlling Finder or Terminal. Installing a startup item. Going online, when cut off.")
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
                Text((s.running ? "Running in the cage" : "Ended") + (s.offline ? ", no internet." : ", online.")).font(.caption).foregroundStyle(.tertiary)
                if !s.taken.isEmpty {
                    Text("Went for: \(s.taken.joined(separator: ", ")). It got trash.").font(.callout).foregroundStyle(Palette.flare)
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
}
