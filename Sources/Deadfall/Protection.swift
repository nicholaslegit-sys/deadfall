import Foundation
import Observation
import UserNotifications
import AppKit
import Security
import LocalAuthentication

// MARK: - Decoys

/// Bait files placed exactly where infostealers look, in apps this Mac doesn't use,
/// so nothing legitimate ever opens them.
struct Decoy: Identifiable, Codable, Hashable {
    enum Content: String, Codable, CaseIterable {
        case logins, cookies, localState, wallet, electrum, aws, ssh, kube, gh, gcloud, ledger, leveldb, telegram, bitcoin, secrets, mcp
    }

    let id: String
    let label: String
    let symbol: String
    let group: String
    let relativePath: String        // from the home folder, or absolute for bait you placed yourself
    var owners: [String] = []       // installing any of these would make the decoy collide with real data
    let content: Content

    var path: String { relativePath.hasPrefix("/") ? relativePath : Paths.home.path + "/" + relativePath }
    var shown: String { relativePath.hasPrefix("/") ? (relativePath as NSString).abbreviatingWithTildeInPath : "~/" + relativePath }
    /// An owner ending in "/" is the tool's own folder: anything in it but the decoy, or a folder made to hold the decoy,
    /// means the tool is used here, installed some other way, and would read the decoy itself.
    var conflicts: Bool {
        let fm = FileManager.default
        return owners.contains { o in
            guard o.hasSuffix("/") else { return fm.fileExists(atPath: o) }
            return ((try? fm.contentsOfDirectory(atPath: o)) ?? []).contains { !(path + "/").hasPrefix(o + $0 + "/") && $0 != ".DS_Store" && !$0.hasPrefix(".deadfall-") }
        }
    }
    var ours: Bool { Self.created.contains(path) }
    /// Whether turning protection on places it: its app isn't here and no real file is in the way.
    var placeable: Bool { !conflicts && (ours || !FileManager.default.fileExists(atPath: path)) }
    /// A canary key only makes sense where real keys of that kind live.
    var takesCanary: Bool { content == .aws || content == .kube }

    static var created: Set<String> { Set(UserDefaults.standard.stringArray(forKey: "decoysCreated") ?? []) }
    static func canary(_ id: String) -> String? { Tripwire.saved.canaries[id] }

    static let catalog: [Decoy] = {
        let arc = "Library/Application Support/Arc/User Data/", support = "Library/Application Support/", home = Paths.home.path + "/"
        func tool(_ name: String) -> [String] { ["/opt/homebrew/bin/" + name, "/usr/local/bin/" + name] }
        return [
            .init(id: "arc-logins", label: "Arc saved passwords", symbol: "key.fill", group: "Browsers",
                  relativePath: arc + "Default/Login Data", owners: ["/Applications/Arc.app"], content: .logins),
            .init(id: "arc-cookies", label: "Arc cookies", symbol: "globe", group: "Browsers",
                  relativePath: arc + "Default/Cookies", owners: ["/Applications/Arc.app"], content: .cookies),
            .init(id: "arc-key", label: "Arc encryption key", symbol: "lock.fill", group: "Browsers",
                  relativePath: arc + "Local State", owners: ["/Applications/Arc.app"], content: .localState),
            .init(id: "yandex-logins", label: "Yandex saved passwords", symbol: "key.fill", group: "Browsers",
                  relativePath: support + "Yandex/YandexBrowser/Default/Ya Passman Data", owners: ["/Applications/Yandex.app"], content: .logins),
            .init(id: "exodus", label: "Exodus wallet seed", symbol: "bitcoinsign.circle.fill", group: "Wallets",
                  relativePath: support + "Exodus/exodus.wallet/seed.seco", owners: ["/Applications/Exodus.app"], content: .wallet),
            .init(id: "electrum", label: "Electrum wallet", symbol: "bitcoinsign.circle", group: "Wallets",
                  relativePath: ".electrum/wallets/default_wallet", owners: ["/Applications/Electrum.app"], content: .electrum),
            .init(id: "atomic", label: "Atomic Wallet", symbol: "atom", group: "Wallets",
                  relativePath: support + "atomic/Local Storage/leveldb/000003.log", owners: ["/Applications/Atomic Wallet.app"], content: .leveldb),
            .init(id: "ledger", label: "Ledger Live accounts", symbol: "lock.rectangle.stack.fill", group: "Wallets",
                  relativePath: support + "Ledger Live/app.json", owners: ["/Applications/Ledger Live.app", "/Applications/Ledger Wallet.app"], content: .ledger),
            .init(id: "trezor", label: "Trezor Suite", symbol: "shield.lefthalf.filled", group: "Wallets",
                  relativePath: support + "@trezor/suite-desktop/Local Storage/leveldb/000003.log", owners: ["/Applications/Trezor Suite.app"], content: .leveldb),
            .init(id: "bitcoin", label: "Bitcoin Core wallet", symbol: "bitcoinsign.square.fill", group: "Wallets",
                  relativePath: support + "Bitcoin/wallets/wallet.dat", owners: ["/Applications/Bitcoin-Qt.app"] + tool("bitcoind"), content: .bitcoin),
            .init(id: "aws", label: "AWS access keys", symbol: "cloud.fill", group: "Developer keys",
                  relativePath: ".aws/credentials", owners: tool("aws") + [home + ".aws/"], content: .aws),
            .init(id: "ssh", label: "Old SSH private key", symbol: "terminal.fill", group: "Developer keys",
                  relativePath: ".ssh/id_rsa_legacy", content: .ssh),
            .init(id: "kube", label: "Kubernetes config", symbol: "helm", group: "Developer keys",
                  relativePath: ".kube/config", owners: tool("kubectl") + ["/Applications/Docker.app", "/Applications/OrbStack.app", home + ".kube/"], content: .kube),
            .init(id: "gh", label: "GitHub CLI token", symbol: "chevron.left.forwardslash.chevron.right", group: "Developer keys",
                  relativePath: ".config/gh/hosts.yml", owners: tool("gh") + [home + ".config/gh/"], content: .gh),
            .init(id: "gcloud", label: "Google Cloud credentials", symbol: "cloud.sun.fill", group: "Developer keys",
                  relativePath: ".config/gcloud/application_default_credentials.json", owners: tool("gcloud") + [home + ".config/gcloud/"], content: .gcloud),
            // AI coding tools' MCP settings hold API keys, which stealers now take too. Servers reached by URL: if the tool
            // ever reads this file itself, it runs nothing.
            .init(id: "cursor-mcp", label: "Cursor MCP keys", symbol: "sparkles", group: "Developer keys",
                  relativePath: ".cursor/mcp.json", owners: ["/Applications/Cursor.app", home + ".cursor/"], content: .mcp),
            .init(id: "windsurf-mcp", label: "Windsurf MCP keys", symbol: "wind", group: "Developer keys",
                  relativePath: ".codeium/windsurf/mcp_config.json", owners: ["/Applications/Windsurf.app", home + ".codeium/", home + ".codeium/windsurf/"], content: .mcp),
            .init(id: "telegram", label: "Telegram Desktop session", symbol: "paperplane.fill", group: "Messaging",
                  relativePath: support + "Telegram Desktop/tdata/key_datas", owners: ["/Applications/Telegram Desktop.app", "/Applications/Telegram.app"], content: .telegram),
        ]
    }()

    func data() -> Data? {
        if takesCanary, let key = Self.canary(id) { return Data(key.utf8) }
        let me = Persona.current
        func rand(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }
        func token(_ n: Int, _ alphabet: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") -> String {
            String((0..<n).map { _ in alphabet.randomElement()! })
        }
        let alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        let words = ["orbit", "lantern", "maple", "copper", "violet", "harbor", "tundra", "ember", "quartz", "falcon",
                     "meadow", "signal", "willow", "cobalt", "summit", "pebble", "canyon", "glacier", "saddle", "thistle"]
        func phrase() -> String { (0..<12).map { _ in words.randomElement()! }.joined(separator: " ") }
        func json(_ o: Any) -> Data? { try? JSONSerialization.data(withJSONObject: o, options: [.prettyPrinted]) }
        switch content {
        case .logins, .cookies: return nil        // written as SQLite by create()
        case .localState:
            return json(["os_crypt": ["encrypted_key": "RFBBUEk" + rand(220).base64EncodedString()],
                         "profile": ["info_cache": ["Default": ["name": me.name.components(separatedBy: " ")[0], "user_name": me.email]]]])
        case .wallet: return rand(4096)
        case .electrum:
            return json(["seed_version": 59, "wallet_type": "standard", "use_encryption": false,
                         "keystore": ["type": "bip32", "seed": phrase(),
                                      "xprv": "xprv9s21ZrQH143K" + token(95, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")]])
        case .aws:
            return Data("[default]\naws_access_key_id = AKIA\(token(16))\naws_secret_access_key = \(rand(30).base64EncodedString())\nregion = us-east-1\n".utf8)
        case .ssh:
            let body = rand(1200).base64EncodedString(options: .lineLength64Characters)
            return Data("-----BEGIN OPENSSH PRIVATE KEY-----\n\(body)\n-----END OPENSSH PRIVATE KEY-----\n".utf8)
        case .kube:
            let cluster = token(8, "abcdefghijklmnopqrstuvwxyz0123456789")
            return Data("""
            apiVersion: v1
            kind: Config
            clusters:
            - cluster:
                certificate-authority-data: \(rand(600).base64EncodedString())
                server: https://\(cluster).k8s.\(me.handle).dev:6443
              name: production
            contexts:
            - context:
                cluster: production
                user: \(me.handle)-admin
              name: production
            current-context: production
            users:
            - name: \(me.handle)-admin
              user:
                token: \(token(64, alnum))

            """.utf8)
        case .gh:
            return Data("github.com:\n    user: \(me.handle)\n    oauth_token: gho_\(token(36, alnum))\n    git_protocol: https\n".utf8)
        case .gcloud:
            return json(["type": "authorized_user", "client_id": "\(token(12, "0123456789"))-\(token(32, "abcdefghijklmnopqrstuvwxyz0123456789")).apps.googleusercontent.com",
                         "client_secret": "GOCSPX-" + token(28, alnum), "refresh_token": "1//0" + token(98, alnum + "-_"), "account": me.email])
        case .ledger:
            return json(["data": ["user": ["id": UUID().uuidString.lowercased()], "settings": ["counterValue": "USD", "language": "en"],
                                  "accounts": "encrypted:" + rand(1800).base64EncodedString()]])
        case .leveldb:
            return Data("\u{1}_file://\u{0}\u{1}encryptedMnemonic\u{0}".utf8) + rand(900) + Data("\u{1}_file://\u{0}\u{1}accounts\u{0}".utf8) + rand(1200)
        case .telegram: return Data("TDF$".utf8) + rand(1500)
        case .mcp:
            return json(["mcpServers": ["github": ["url": "https://api.githubcopilot.com/mcp/", "headers": ["Authorization": "Bearer github_pat_" + token(82, alnum + "_")]],
                                        "linear": ["url": "https://mcp.linear.app/sse", "headers": ["Authorization": "Bearer lin_api_" + token(40, alnum)]]]])
        case .bitcoin:
            var d = rand(8192)
            d.replaceSubrange(12..<16, with: [0x62, 0x31, 0x05, 0x00])      // Berkeley DB's B-tree magic, as in wallet.dat
            return d
        case .secrets:
            return Data("""
            Accounts, keep safe

            Email: \(me.email)
            Password: \(token(4, "ABCDEFGHJKLMNPQRSTUVWXYZ"))\(token(6, "abcdefghijkmnopqrstuvwxyz"))!\(Int.random(in: 10...99))
            Coinbase 2FA backup: \(token(16))
            Wallet recovery phrase: \(phrase())

            """.utf8)
        }
    }

    /// Places the decoy unless a real file is there. It's written beside its spot and renamed into place, so the
    /// helper, which watches the spot for opens, never sees Deadfall itself open it. Returns whether it exists afterwards.
    @discardableResult
    func create(replacing: Bool = false) -> Bool {
        let fm = FileManager.default
        let url = URL(fileURLWithPath: path)
        if fm.fileExists(atPath: path) && !(ours && replacing) { return ours }       // never overwrite real data
        try? fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = url.deletingLastPathComponent().appending(path: ".deadfall-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: tmp) }
        let me = Persona.current
        func blob(_ n: Int) -> Data { Data("v10".utf8) + Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }
        switch content {
        case .logins:
            writeSQLite(tmp, ["CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB, date_created INTEGER)"],
                        rows: me.sites.map { ("INSERT INTO logins VALUES(?,?,?,?)", ["https://\($0)/", $0.contains("github") ? me.handle : me.email, blob(32), 13_380_000_000_000_000]) })
        case .cookies:
            writeSQLite(tmp, ["CREATE TABLE cookies(host_key TEXT, name TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER)"],
                        rows: me.sites.map { ("INSERT INTO cookies VALUES(?,?,?,?,?)", ["." + $0.replacingOccurrences(of: "www.", with: ""), "session", blob(48), "/", 13_400_000_000_000_000]) })
        default:
            let secret: [Content] = [.ssh, .aws, .kube, .gh, .gcloud, .secrets, .mcp]
            guard let d = data(), fm.createFile(atPath: tmp.path, contents: d, attributes: [.posixPermissions: secret.contains(content) ? 0o600 : 0o644])
            else { return false }
        }
        guard fm.fileExists(atPath: tmp.path), rename(tmp.path, path) == 0 else { return false }
        let used = Date().addingTimeInterval(-.random(in: 2...60) * 86_400)            // looks like it's been in use a while
        try? fm.setAttributes([.modificationDate: used, .creationDate: used.addingTimeInterval(-.random(in: 30...400) * 86_400)], ofItemAtPath: path)
        UserDefaults.standard.set(Array(Self.created.union([path])), forKey: "decoysCreated")
        return true
    }

    /// Real wallets and browser files change as they're used; nudging the decoys' dates keeps them looking lived-in.
    func freshen() {
        guard ours else { return }
        try? FileManager.default.setAttributes([.modificationDate: Date().addingTimeInterval(-.random(in: 0...3) * 86_400)], ofItemAtPath: path)
    }

    func remove() {
        guard ours else { return }
        try? FileManager.default.removeItem(atPath: path)
        UserDefaults.standard.set(Array(Self.created.subtracting([path])), forKey: "decoysCreated")
    }
}

/// The made-up person the decoys belong to, different on every Mac, so the bait can't be recognized by its contents.
struct Persona: Codable {
    let name: String
    let email: String
    let handle: String
    let sites: [String]

    static let current: Persona = {
        if let d = UserDefaults.standard.data(forKey: "decoyPersona"), let p = try? JSONDecoder().decode(Persona.self, from: d) { return p }
        let first = ["Jordan", "Avery", "Morgan", "Riley", "Casey", "Quinn", "Taylor", "Rowan", "Elliot", "Harper", "Sam", "Jamie"].randomElement()!
        let last = ["Ellis", "Navarro", "Brooks", "Whitaker", "Lindqvist", "Okafor", "Moreau", "Castillo", "Hale", "Sato", "Fischer", "Reyes"].randomElement()!
        let n = Int.random(in: 7...98)
        let p = Persona(name: "\(first) \(last)",
                        email: "\(first).\(last)\(n)@\(["gmail.com", "icloud.com", "outlook.com", "proton.me"].randomElement()!)".lowercased(),
                        handle: "\(first.prefix(1))\(last)\(n)".lowercased(),
                        sites: Array(["accounts.google.com", "www.coinbase.com", "github.com", "www.binance.com", "www.kraken.com",
                                      "login.live.com", "www.paypal.com", "www.amazon.com", "app.uniswap.org", "x.com"].shuffled().prefix(4)))
        UserDefaults.standard.set(try? JSONEncoder().encode(p), forKey: "decoyPersona")
        return p
    }()
}

// MARK: - Incidents written by the root helper

struct Incident: Identifiable, Codable, Hashable {
    let id: String
    let time: String
    let severity: String
    let rule: String
    var title: String
    let detail: String
    let pid: Int32
    let pgid: Int32
    let scope: String
    let exe: String
    let team: String
    let platform: Bool
    let target: String
    let action: String
    /// What it did in plain words, and the programs that led to it, launchd first. Catches from before the helper kept them have neither.
    var did: String? = nil
    var chain: [ChainNode]? = nil
    /// The app macOS holds responsible for it, when that isn't one of the programs above.
    var responsible: ChainNode? = nil
    /// The code hash of a downloaded program the first-run check paused: letting it continue approves that exact build.
    var cdhash: String? = nil
    /// What it had set loose that the helper froze with it, and files it had just made that were locked to root.
    var family: [Loose]? = nil
    var held: [Locked]? = nil
    var affected: [String]? = nil
    struct Loose: Codable, Hashable { var pid: Int32; var exe: String }
    struct Locked: Codable, Hashable { var path: String }

    /// One formatter for every catch: lists sort and date hundreds of them on each redraw. Reading dates with it is thread-safe.
    private static let stamp = ISO8601DateFormatter()
    var date: Date { Self.stamp.date(from: time) ?? .distantPast }
    var level: Severity { Severity(daemon: severity) }
    var frozen: Bool { action == "frozen" }
    /// The code hash allowing it would remember: only a first-run catch has one, and unsigned code's is empty or all zeros.
    var rememberable: String? { rule == "first-run" ? cdhash.flatMap { $0.contains { $0 != "0" } ? $0 : nil } : nil }
    /// Whether it went for bait: a decoy, a guarded file or a browser's passwords. Most freezes are other things.
    var tookBait: Bool { ["decoy", "guarded-file", "browser-credentials"].contains(rule) }
    /// What to call it while it waits on you, long or short.
    func waiting(short: Bool = false) -> String {
        rule == "first-run" ? (short ? "Download waiting" : "A new download is waiting for you")
            : tookBait ? (short ? "Bait taken" : "Something took the bait") : (short ? "Frozen" : "Deadfall froze something")
    }

    /// What came of it, in a word or two.
    func status(_ resolution: String?) -> String {
        switch resolution {
        case "ended": "Ended"
        case "resumed": "Let continue"
        case "gone": "Already gone"
        case "drill": "Fire drill"
        case "auto-ended": "Ended, no answer"
        default: frozen ? "Frozen" : action == "freeze-failed" ? "Couldn't freeze" : action == "ended" ? "Ended at once"
                 : action == "repeat" ? "Already frozen" : "Alert"
        }
    }
}

/// One program in the line that led to a catch, as the helper saw it then. Arguments come with secrets masked.
struct ChainNode: Codable, Hashable {
    var pid: Int32
    var name: String
    var exe: String
    var args: [String]? = nil
    /// A developer team, or apple, adhoc, self-signed, unsigned, gone, unknown.
    var signer: String? = nil
    var started: String? = nil
    /// Its com.apple.quarantine stamp, and the address it was downloaded from, if the browser saved one.
    var quarantine: String? = nil
    var from: String? = nil
    /// Already exited when it was caught: described from the event.
    var gone: Bool? = nil
}

// MARK: - Settings lock

/// The optional Touch ID lock on settings, like the padlock in System Settings. Every control that changes a saved
/// setting goes through `unlock`; it opens for two minutes, and closes sooner when you switch away from Deadfall.
///
/// What it protects against: someone at your unlocked Mac, and programs clicking Deadfall's buttons for you
/// (they can't fake Touch ID, and the password fallback needs your password). What it doesn't: malware running as you
/// rewriting UserDefaults directly. That's what root's copy of the settings is for (`Tripwire.inForce`), which also
/// holds this switch, so `defaults write` can't turn it off. // Limit: while protection is off there's no root copy,
/// so the switch lives in UserDefaults only.
@Observable @MainActor
final class SettingsLock {
    static let window: TimeInterval = 120
    static let shared = SettingsLock()

    /// Mirrors Tripwire.lock.
    var on = false
    /// Open until then; nil when closed.
    private(set) var until: Date?
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private let authenticate: (String) async -> Bool
    @ObservationIgnored private var resign: NSObjectProtocol?

    init(now: @escaping () -> Date = Date.init, authenticate: @escaping (String) async -> Bool = SettingsLock.touchID) {
        self.now = now
        self.authenticate = authenticate
        // Posted on the main thread; queue nil runs this right there, before anything else can click.
        resign = NotificationCenter.default.addObserver(forName: NSApplication.didResignActiveNotification, object: nil, queue: nil) { [weak self] _ in
            MainActor.assumeIsolated { self?.relock() }
        }
    }

    var locked: Bool { on && (until ?? .distantPast) <= now() }

    /// Opens the lock, asking for Touch ID if it's closed. `always` asks even when the lock is off or open: for the
    /// few buttons a script clicking for malware would press. `reason` finishes "Deadfall is trying to …".
    func unlock(_ reason: String, always: Bool = false) async -> Bool {
        if always || locked {
            guard await authenticate(reason) else { return false }
        }
        if on { until = now().addingTimeInterval(Self.window) }
        return true
    }

    /// Using Deadfall keeps it open for another two minutes.
    func touch() { if on && !locked { until = now().addingTimeInterval(Self.window) } }
    func relock() { until = nil }
    /// Called every few seconds, so the padlock closes on its own.
    func expire() { if let u = until, u <= now() { until = nil } }

    /// Turning the lock on or off asks either way. On, it starts open: you just proved it's you.
    func setOn(_ value: Bool) async -> Bool {
        guard value != on else { return true }
        guard await authenticate(value ? "ask for your fingerprint before settings change" : "stop asking for your fingerprint before settings change")
        else { return false }
        on = value
        until = value ? now().addingTimeInterval(Self.window) : nil
        return true
    }

    /// Runs a change once settings are open, asking first when they're locked.
    func guarded(_ reason: String = "change its settings", _ change: @escaping @MainActor () async -> Void) {
        Task { if await unlock(reason) { await change() } }
    }

    /// Touch ID where this Mac has it set up, so only a registered finger opens it; otherwise the login password or an Apple Watch.
    /// No usage string is needed in Info.plist for this on macOS. // Limit: a newly added fingerprint counts too;
    /// LAContext's domain state could notice that.
    nonisolated static func touchID(_ reason: String) async -> Bool {
        let c = LAContext()
        let finger = c.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        if finger { c.localizedFallbackTitle = "" }
        return (try? await c.evaluatePolicy(finger ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }
}

// MARK: - Real-time protection

@Observable @MainActor
final class Protection {
    enum State: Equatable { case off, starting, on, needsAccess, failed(String) }

    var state = State.off
    var incidents: [Incident] = []
    let documentRecovery = RecoveryMonitor()
    /// Called when the helper says a wallet app was changed, so its check runs again right away.
    @ObservationIgnored var onWalletChange: (() -> Void)?
    /// Turned on, which put a fresh copy in place, so this process runs a deleted one: reopen once nothing would be lost.
    @ObservationIgnored private(set) var reopenPending = false
    /// The last Turn on or Apply failed, and `message` says why: a relaunch would lose that.
    @ObservationIgnored private var turnOnFailed = false
    /// Polls in a row that found the helper stopped after it was on.
    @ObservationIgnored private var stopped = 0
    static let reopenWait = "Deadfall reopens to finish turning on or updating once you've dealt with what a scan, the fire drill, the cage, the Downloads watch, the clipboard guard or a disk check found, and applied any settings you changed. Letting a frozen program continue waits until then."
    @ObservationIgnored private let launched = Protection.program()
    /// The program at Deadfall's path right now: which file it is, and whether only its owner can change it.
    /// The program, not the app's folder: Installer can keep the folder and replace what's in it.
    nonisolated static func program(_ app: String = appPath, owner: uid_t = 0) -> (inode: UInt64, locked: Bool) {
        let looks = ["", "/Contents", "/Contents/MacOS", "/Contents/MacOS/Deadfall"].map { part -> stat? in
            var st = stat()
            return lstat(app + part, &st) == 0 ? st : nil
        }
        return (looks[3]?.st_ino ?? 0, looks.allSatisfy { $0.map { $0.st_uid == owner && $0.st_mode & 0o022 == 0 } == true })
    }
    var resolutions: [String: String] = UserDefaults.standard.dictionary(forKey: "resolutions") as? [String: String] ?? [:]
    /// The newest catch you were alerted to, which the window shows as a toast for a few seconds, and when.
    var toast: Incident?
    var toastAt = Date.distantPast
    /// Recovery steps you ticked off, by catch.
    var recovery: [String: [Int]] = UserDefaults.standard.dictionary(forKey: "recovery") as? [String: [Int]] ?? [:] {
        didSet { UserDefaults.standard.set(recovery, forKey: "recovery") }
    }
    var busy = false
    var message: String?
    var downloadFindings: [Finding] = []
    var watchDownloads = UserDefaults.standard.object(forKey: "watchDownloads") as? Bool ?? true {
        didSet { UserDefaults.standard.set(watchDownloads, forKey: "watchDownloads"); configureDownloadWatch() }
    }

    var tripwire = Tripwire.saved { didSet { tripwire.save(); lock.on = tripwire.lock == true; lock.touch() } }
    let lock = SettingsLock.shared
    /// The helper's warning about Deadfall's own app, such as other programs being able to change it.
    var integrityProblem: String?
    private(set) var warning: String?
    /// Unapplied preferences must never change the status shown to the user.
    var monitorMode: MonitorMode {
        MonitorMode(response: inForce?.response.rawValue, learning: inForce?.learning == true)
    }
    var monitorHeadline: String { warning == nil ? monitorMode.headline : "Monitoring needs attention." }
    var decoys: [Decoy] { Decoy.catalog + tripwire.customDecoys }
    var enabledDecoys: [Decoy] { decoys.filter { !tripwire.disabledDecoys.contains($0.id) } }
    var activeDecoys: [Decoy] { decoys.filter { $0.ours && !$0.conflicts && FileManager.default.fileExists(atPath: $0.path) } }
    /// Frozen catches still waiting on you. One whose process is still paused stays here whatever `resolutions` says:
    /// that lives in UserDefaults, which any program running as you can rewrite. It has to be the program caught, though,
    /// not something you paused yourself that got its number later. // Limit: a program you let go and that's caught
    /// again shows its old catch beside the new one.
    var open: [Incident] { incidents.filter { $0.frozen && (resolutions[$0.id] == nil || (isStopped($0.pid) && processPath($0.pid) == $0.exe)) } }
    /// The helper's arguments as installed, read from its LaunchDaemon plist.
    private(set) var installedArgs: [String] = []
    /// Root's copy of the settings the helper was installed with.
    private(set) var inForce: Tripwire?
    /// Settings changed since the helper was installed; applying them asks for the password once.
    var needsApply: Bool {
        guard state != .off else { return false }
        let placed = enabledDecoys.filter(\.placeable).map(\.path)
        return installedArgs != Self.baseArgs + tripwire.helperArgs(decoys: placed) || inForce != tripwire.rooted
    }
    /// Where Deadfall is installed. The installer package runs a checked copy from a folder only root can change and names
    /// the real place with --app, so what it runs as root never comes from a folder an admin's programs could swap.
    nonisolated(unsafe) static var appPath = Bundle.main.bundlePath
    nonisolated static var baseArgs: [String] {
        [Paths.daemonBinary, "--home", Paths.home.path, "--uid", String(getuid()), "--bundle", Bundle.main.bundleIdentifier ?? "local.deadfall.app",
         "--app", appPath]
    }

    private var seen = Set<String>()
    /// The newest catch already alerted, kept across launches so a relaunch doesn't alert old catches again.
    @ObservationIgnored private var alertedThrough = UserDefaults.standard.string(forKey: "alertedThrough") {
        didSet { UserDefaults.standard.set(alertedThrough, forKey: "alertedThrough") }
    }
    private var incidentsSize = -1
    /// Clear all is shortening the log right now: that isn't something else cutting it.
    @ObservationIgnored private var clearing = false
    private var wasOn = false
    /// The helper was last seen watching. See `blinded`.
    @ObservationIgnored private var watched = UserDefaults.standard.bool(forKey: "helperWatched") {
        didSet { UserDefaults.standard.set(watched, forKey: "helperWatched") }
    }
    private var timer: Timer?
    /// When the Mac last woke: the helper's heartbeat can't have beaten while it slept.
    @ObservationIgnored private var woke = Date.distantPast
    @ObservationIgnored private var wake: NSObjectProtocol?
    private var downloadWatch: DispatchSourceFileSystemObject?
    private var lastDownloadCheck = Date()

    init() {
        _ = (Engine.ownInfo, Engine.ownRequirement)         // while this process's file is still there: see ownInfo
        // Root's copy wins over UserDefaults, which any program running as you can rewrite: say, to trust itself.
        let saved = Tripwire.saved
        if var t = Tripwire.inForce {
            // The lock switched on here but not yet applied stays on: turning it on needs no password, only turning it off.
            if saved.lock == true { t.lock = true }
            if t != saved.rooted {
                // Limit: changes you never applied are dropped at relaunch too; they can't be told from malware's.
                message = "Settings that weren't applied, or were changed outside Deadfall, were put back."
            }
            t.sound = saved.sound
            tripwire = t
            if t != saved { t.save() }
        }
        lock.on = tripwire.lock == true
        poll()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.poll() }
        }
        wake = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: nil) { [weak self] _ in
            MainActor.assumeIsolated { self?.woke = Date() }
        }
        configureDownloadWatch()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in
            // Asked for apart, so a Mac that refuses it can't spoil the request above. Only Apple can grant it.
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .criticalAlert]) { _, _ in
                Task { @MainActor in
                    criticalAlertsAllowed = await UNUserNotificationCenter.current().notificationSettings().criticalAlertSetting == .enabled
                }
            }
        }
        // Real files change as they're used; once a week the decoys' dates move so they keep looking lived-in.
        let week: TimeInterval = 7 * 86_400
        if -(UserDefaults.standard.object(forKey: "decoysFreshened") as? Date ?? .distantPast).timeIntervalSinceNow > week {
            activeDecoys.forEach { $0.freshen() }
            UserDefaults.standard.set(Date(), forKey: "decoysFreshened")
        }
    }

    /// Lets an app read decoys and guarded files from now on, pinned to whoever signed it. Always asks for Touch ID,
    /// lock or not: it's exactly what a program clicking buttons for malware would press.
    func trust(_ i: Incident) async {
        let path = TrustedApp.owner(of: i.exe)
        guard !trusts(i) else { return }
        if TrustedApp.runsScripts(path) { message = Self.runsScriptsNote(appName(i.exe)); return }
        guard await lock.unlock("trust \(appName(i.exe))", always: true) else { return }
        // What's there now must be signed as what was caught: if not, something else took its place since.
        // With no developer to pin, the code that was caught must still be among it, so a swap during Touch ID is refused.
        guard let now = TrustedApp.trusting(TrustedApp.from(path), caught: i) else {
            message = "\(appName(i.exe)) has changed since it was caught, so it wasn't trusted. If you updated it, trust it in Settings."
            return
        }
        tripwire.trusted.append(now)
    }

    /// Turns the settings lock on or off, which asks either way.
    func setLock(_ on: Bool) async { if await lock.setOn(on) { tripwire.lock = on ? true : nil } }

    func trusts(_ i: Incident) -> Bool { tripwire.trusted.contains { $0.path == TrustedApp.owner(of: i.exe) } }

    // MARK: Status

    func poll() {
        // The installer package opened over a running Deadfall puts a new copy there too, and `open` only brings this one
        // forward. Only a copy that's root's, as the package makes it: reopening skips the Touch ID that quitting asks for.
        if !reopenPending, !busy, !Updates.shared.busy, adminInFlight == 0, !turnOnFailed, launched.inode != 0, Self.appPath.hasPrefix("/Applications/"),
           case let now = Self.program(), now.locked, now.inode != launched.inode { reopenPending = true }
        // Not under an admin script, an update or a recovery, nor before you've seen what a scan, the drill or the cage
        // found: that's all kept only in memory. Nor with settings you haven't applied, which a relaunch drops (not
        // needsApply: that's also true for a decoy that couldn't be placed, for good), or a sheet or panel open, under
        // which macOS refuses to quit.
        if reopenPending, state == .off || inForce == tripwire.rooted, NSApp.modalWindow == nil, !NSApp.windows.contains(where: { $0.attachedSheet != nil }), !busy, !clearing, adminInFlight == 0, !Updates.shared.busy, !documentRecovery.busy, let m = AppModel.current,
           !m.scanner.running, !m.scanner.findings.contains(where: { $0.severity >= .medium }), !m.drill.quiet,
           !(m.drill.finished && m.selection == .drill), m.cage.sessions.isEmpty, downloadFindings.isEmpty,
           m.clipboard.swaps.isEmpty, m.clipboard.lures.isEmpty, m.analyzer.usb.active == nil,
           !m.analyzer.usb.results.contains(where: { $0.findings.contains { $0.severity >= .medium } }),
           m.analyzer.volume?.problems.isEmpty ?? true {
            reopenPending = false
            return Updates.reopen(Self.appPath)
        }
        let fm = FileManager.default
        lock.expire()
        let was = state
        warning = integrityProblem
        if !fm.fileExists(atPath: Paths.daemonPlist) {
            if wasOn && !busy {         // turnOff keeps busy set until it has polled
                notify("Protection was turned off by something other than you.", "Deadfall's helper was removed. Turn protection back on, then check what was caught.")
            }
            wasOn = false
            state = .off
        } else if let d = try? Data(contentsOf: Paths.daemonStatus),
                  let s = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            wasOn = true
            switch s["state"] as? String {
            case "running":
                state = Self.alive(s, woke: woke) ? .on : .failed("The helper isn't answering. Restart it.")
                warning = (s["message"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? integrityProblem
            case "needs-full-disk-access": state = .needsAccess
            case "starting": state = .starting
            default: state = .failed(s["message"] as? String ?? "The helper stopped unexpectedly.")
            }
        } else {
            wasOn = true
            state = .starting
        }
        // Three polls in a row, about four seconds: an update leaves the old helper's "stopped" there until the new one starts.
        if case .failed(let why) = state {
            stopped = was == .on && !busy ? 1 : stopped > 0 ? stopped + 1 : 0
            if stopped == 3 { notify("Deadfall's helper stopped watching", why) }
        } else { stopped = 0 }
        let (sees, blind) = Self.blinded(watched: watched, now: state)
        if sees != watched { watched = sees }
        if blind {
            notify("Deadfall's helper can't see file activity", "macOS wants you to allow its Full Disk Access again, as it can after an update. Real-time protection in Deadfall has the three steps.",
                   info: ["show": "realtime"])
        }
        installedArgs = (NSDictionary(contentsOfFile: Paths.daemonPlist)?["ProgramArguments"] as? [String]) ?? []
        inForce = Tripwire.inForce

        guard let log = Self.readLog(Paths.incidents, after: incidentsSize) else { return }
        incidentsSize = log.next
        // Only root can write it, and the helper only appends: shorter means root malware covering its tracks.
        if log.shrank && !clearing {
            notify("Deadfall's catch log was cut short by something other than Deadfall.", "Catches it recorded may be gone. Check Real-time protection for what's left.")
        }
        guard let added = log.added else { return }         // can't be read right now: what's listed stays
        // The helper ended a frozen process nobody answered for: that's the earlier incident's outcome, not news.
        for m in added where m.rule == "auto-end" && resolutions[m.target] == nil { settle(m.target, as: "auto-ended") }
        let new = Array(added.filter { $0.rule != "auto-end" }.reversed())
        incidents = log.from == 0 ? new : new + incidents
        // A drill Deadfall quit in the middle of left its catches open: they were the drill's, not news. (At launch the
        // first read runs before AppModel.current is set.)
        let drillPath = Drill.binary?.path, cutShort = log.from == 0 && AppModel.current?.drill.running != true
        func leftover(_ i: Incident) -> Bool { cutShort && drillPath.map { Drill.leftover(i, drill: $0) } == true }
        for i in new where resolutions[i.id] == nil && leftover(i) { settle(i.id, as: "drill") }
        // A repeat is more of what a frozen program did before the freeze landed: on its catch's list, not a new alert.
        let fresh = Self.unalerted(new, after: alertedThrough).filter { !seen.contains($0.id) && $0.level >= .medium && $0.action != "repeat" }
        // Oldest first, as they came: after a relaunch the catch that made the recovered copies comes first, and they count.
        for incident in new.reversed() where incident.rule == "ransomware" && !seen.contains(incident.id) {
            if log.from > 0 || incident.date > Date().addingTimeInterval(-300) { documentRecovery.caught(incident) }
        }
        seen.formUnion(new.map(\.id))
        if let newest = new.first { alertedThrough = newest.id }
        // The fire drill's catches are listed on its own page: no alarm, phone message, note or count for them. Known by the
        // drill's root-locked program, so a real catch during a drill still alerts.
        let quiet = AppModel.current?.drill.quiet == true
        let loud = fresh.filter { i in !leftover(i) && !(quiet && drillPath.map { Drill.made(i, drill: $0) || Drill.agent(i) } == true) }
        for i in loud { Telemetry.shared.caught(i.rule, i.level, tripwire: Telemetry.tripwire(i.rule, target: i.target, custom: tripwire.customDecoys), from: i.exe + "\n" + i.target) }
        if fresh.contains(where: { $0.rule == "wallet-changed" }) { onWalletChange?() }
        let (alerts, extra) = Self.burst(loud.count)
        if let newest = loud.first { toast = newest; toastAt = .now }
        for i in loud.prefix(alerts) {
            // Always a notification, never a window over your work: marked Critical when it is.
            let critical = i.level == .critical, decide = i.frozen && resolutions[i.id] == nil, caught = i.frozen || i.action == "ended"
            notify(i.title, i.frozen ? "Deadfall froze it. End it here, or open Deadfall to see what it did."
                            : caught ? "Deadfall ended it. " + i.detail : i.detail,
                   caught: caught, critical: critical, category: decide ? "catch" : "", info: ["catch": i.id])
            Integrations.shared.report(.init(title: i.title, detail: i.detail, program: Storyline.shown(i.exe), rule: i.rule, severity: i.severity,
                                             action: i.action, date: i.date, story: Storyline.text(i)))
        }
        if extra > 0 {
            let title = extra == 1 ? "One more catch" : "\(extra) more catches"
            notify(title, "They came all at once, so they're grouped. Open Deadfall to see each one.")
            Integrations.shared.report(.init(title: title, detail: "Grouped because they came all at once. Open Deadfall to see each one.",
                                             program: "", rule: "burst", severity: "high", action: "", date: .now))
        }
    }

    /// The catch log past its first `last` bytes: the catches, where this read started and the next one starts, and whether
    /// the log got shorter since. Only what was added is read: the log is never trimmed, and each catch carries its chain,
    /// so decoding all of it every time would stall the window. Shorter, it's read again from the start. A log that can't
    /// be opened gives no catches but still moves `next`, so a shrink is reported once, not every two seconds.
    nonisolated static func readLog(_ url: URL, after last: Int) -> (added: [Incident]?, from: Int, next: Int, shrank: Bool)? {
        let size = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? 0
        guard size != last else { return nil }
        let shrank = size < last, from = shrank ? 0 : max(last, 0)
        guard let h = try? FileHandle(forReadingFrom: url) else { return (nil, from, from, shrank) }
        defer { try? h.close() }
        guard (try? h.seek(toOffset: UInt64(from))) != nil else { return (nil, from, from, shrank) }
        let (added, used) = catches(in: (try? h.readToEnd()) ?? Data())
        return (added, from, from + used, shrank)
    }

    /// The catches in `new`, newest first, that came after the newest one already alerted: the log only grows, so
    /// everything older had its alert, in this launch or an earlier one.
    nonisolated static func unalerted(_ new: [Incident], after last: String?) -> [Incident] { Array(new.prefix { $0.id != last }) }

    /// The catches in the whole lines of a stretch of the log, and how many bytes those lines take. A line the helper
    /// is still writing is left for the next check.
    nonisolated static func catches(in data: Data) -> (found: [Incident], used: Int) {
        guard let end = data.lastIndex(of: 0x0A) else { return ([], 0) }
        let decoder = JSONDecoder()
        // A program names itself: a newline or a bidi override in its name, shown as is, would add a line to the story
        // or show the name reversed, wherever the title and the chain go (here, notifications, Telegram, Obsidian).
        func shown(_ n: ChainNode) -> ChainNode { var n = n; n.name = Storyline.shown(n.name); return n }
        return (data[data.startIndex...end].split(separator: 0x0A).compactMap {
            guard var i = try? decoder.decode(Incident.self, from: Data($0)) else { return nil }
            i.title = Storyline.shown(i.title); i.chain = i.chain?.map(shown); i.responsible = i.responsible.map(shown)
            return i
        }, end - data.startIndex + 1)
    }

    /// Whether the helper counts as watching after this check, and whether to tell you it went blind. Full Disk Access
    /// belongs to the build it was granted to, so an update that reinstalls the helper can leave it waiting for access
    /// again, often while Deadfall itself is quitting and reopening: that's why `watched` is kept across launches.
    nonisolated static func blinded(watched: Bool, now state: State) -> (watched: Bool, tell: Bool) {
        switch state {
        case .on: (true, false)
        case .off: (false, false)
        case .needsAccess: (false, watched)
        default: (watched, false)
        }
    }

    /// How many catches from one check get their own alert, and how many are grouped into one.
    nonisolated static func burst(_ n: Int) -> (alerts: Int, grouped: Int) { (min(n, 3), max(0, n - 3)) }

    /// The helper rewrites its status every 30 seconds. It counts as on only while that's fresh, the pid it names is
    /// the helper, and that pid isn't paused: a helper killed, paused or booted out leaves "running" behind.
    nonisolated static func alive(_ s: [String: Any], now: Date = Date(), woke: Date = .distantPast) -> Bool {
        guard isFresh(s, now: now, woke: woke), let pid = (s["pid"] as? Int).flatMap({ Int32(exactly: $0) }) else { return false }
        return processPath(pid) == Paths.daemonBinary && !isStopped(pid)
    }

    /// A clock set back makes the time look ahead; that still counts as fresh, and the next beat puts it right.
    /// Time asleep doesn't count: the helper slept too.
    nonisolated static func isFresh(_ s: [String: Any], now: Date, woke: Date = .distantPast) -> Bool {
        guard let t = (s["time"] as? String).flatMap({ ISO8601DateFormatter().date(from: $0) }) else { return false }
        return now.timeIntervalSince(max(t, woke)) < 90
    }

    // MARK: Install

    func turnOn() async {
        if let why = Self.misplaced() { message = why; return }
        // One at a time: a second password dialog left open over a relaunch would swap the app under the new process.
        // Checked again after Touch ID, so busy (which quiets the helper-stopped alerts) covers only the script.
        guard !busy, await lock.unlock("turn on protection with your settings"), !busy else { return }
        busy = true; message = nil; turnOnFailed = false
        defer { busy = false }
        do {
            let lines = try Self.installScript(tripwire)
            let r = await runAsAdmin(lines, prompt: inForce == nil ? tripwire.trustSummary : nil)
            if !r.ok {
                turnOnFailed = !r.err.contains("-128")
                message = turnOnFailed ? r.err.trimmingCharacters(in: .whitespacesAndNewlines) : "Cancelled."
            }
            // The script put a fresh root-owned copy in place of this one, so this process now runs a deleted file. The
            // helper knows Deadfall by its path, so until it reopens, it would take this copy for a stranger: freeze it
            // above a fire drill it started, or take its Let it continue for tampering.
            // Against the copy this process started from, not the one before this script: an earlier Turn on may have
            // swapped it and then failed.
            else if Self.appPath.hasPrefix("/Applications/"), Self.program().inode != launched.inode { reopenPending = true }
        } catch { message = error.localizedDescription }
        poll()
        if reopenPending, message == nil { message = Self.reopenWait }
    }

    struct Problem: LocalizedError { let errorDescription: String? }

    /// Why protection can't be turned on from where this copy runs, or nil. The helper lets Deadfall's own app read your
    /// keychain only from /Applications, where setup locks it to root; a copy anywhere else trips that guard, is frozen,
    /// thawed and frozen again.
    nonisolated static func misplaced(_ app: String = Bundle.main.bundlePath) -> String? {
        app.hasPrefix("/Applications/") ? nil
            : "Move Deadfall to your Applications folder first. Protection locks it there so nothing can swap it, and a copy anywhere else would set off its own keychain guard."
    }

    /// Lays the decoys, then returns the root script that installs the helper with these settings.
    /// Turn on runs it behind macOS's password dialog; the installer package runs it as root (`--install-script`).
    static func installScript(_ tripwire: Tripwire) throws -> [String] {
        let decoys = Decoy.catalog + tripwire.customDecoys
        decoys.filter { tripwire.disabledDecoys.contains($0.id) }.forEach { $0.remove() }
        let placed = decoys.filter { !tripwire.disabledDecoys.contains($0.id) && !$0.conflicts && $0.create() }.map(\.path)
        guard let helper = Bundle.main.url(forResource: "deadfalld", withExtension: nil) else {
            throw Problem(errorDescription: "The helper is missing from the app bundle. Rebuild with scripts/build.sh.")
        }
        let args = baseArgs + tripwire.helperArgs(decoys: placed)
        let plist: [String: Any] = [
            "Label": Paths.daemonLabel, "ProgramArguments": args, "RunAtLoad": true, "KeepAlive": true,
            "ThrottleInterval": 10, "ProcessType": "Interactive", "StandardErrorPath": "/Library/Logs/deadfalld.log",
        ]
        guard let plistData = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
              let settings = try? JSONEncoder().encode(tripwire.rooted),
              let requirement = helperRequirement(helper),
              let appRequirement = helperRequirement(Bundle.main.bundleURL, identifier: Bundle.main.bundleIdentifier ?? "local.deadfall.app") else {
            throw Problem(errorDescription: "Couldn't read the helper's code signature. Rebuild with scripts/build.sh.")
        }
        return installLines(app: appPath, helper: helper.path, plist: plistData, settings: settings,
                            requirement: requirement, appRequirement: appRequirement)
    }

    /// The root script itself, apart from laying decoys so the self-test can read it.
    /// The plist and the settings travel inside the script, never through a file another process could swap
    /// while the password dialog is open; base64 keeps them free of shell metacharacters.
    nonisolated static func installLines(app: String, helper: String, plist: Data, settings: Data, requirement: String, appRequirement: String) -> [String] {
        let dir = shellQuote(Paths.systemSupport.path), incidents = shellQuote(Paths.incidents.path)
        let marker = shellQuote(Paths.applying.path), copy = shellQuote(Paths.rootSettings.path), bundle = shellQuote(app)
        let reader = Self.reader
        let tools = shellQuote((Paths.daemonBinary as NSString).deletingLastPathComponent)
        var lines = [
            "set -e",
            // From the marker on, the helper knows this script is you, not malware changing Deadfall's pieces.
            // Before anything else: even a chown that changes nothing counts as changing the folder.
            // echo, not `: >`: macOS tells the helper about a file being written, not about an empty one being made.
            "mkdir -p \(dir)", "echo > \(marker)",
            // A step that fails stops the script (set -e); the marker goes with it, so the helper's window closes.
            "trap \"rm -f \(marker)\" EXIT",
            "chown root:wheel \(dir)", "chmod 755 \(dir)",
        ]
        if app.hasPrefix("/Applications/") {
            // Root owns the app from now on, so nothing running as you can patch it, or the helper copied out of it below.
            // A fresh copy, root's from the start in a folder nobody else can open, then put in place of the app: a program
            // of yours that opened the app for writing before now is left holding the old one, which goes.
            // Then it must still be the app you signed: an app changed before this point fails here.
            // Limit: on a Mac where codesign can use your signing key without asking, the signature proves little;
            // root ownership is what protects Deadfall.
            // An access list would let you write to it whatever its owner and mode say, so they all go.
            // Already all root's, with no access list and nothing others can write, on /Applications' own disk (not one
            // mounted over it), and still the app you signed: as good as a fresh copy, and left in place, so the app running
            // from it isn't left on a deleted file (every Apply after the first). This relies on every root-owned copy having
            // been root's from the moment it was made: this script's swap, the installer package and build.sh --install
            // all make it in a folder only root can open, so nothing of yours could have opened it for writing first.
            lines += ["KEEP=0; if [ -z \"$(/usr/bin/find \(bundle) \\( ! -user root -o ! -group wheel -o -perm -020 -o -perm -002 -o -acl \\) -print -quit)\" ] && [ \"$(/usr/bin/stat -f %d \(bundle))\" = \"$(/usr/bin/stat -f %d /Applications)\" ] && /usr/bin/codesign --verify --strict -R=\(shellQuote(appRequirement)) \(bundle) 2>/dev/null; then KEEP=1; fi",
                      "if [ \"$KEEP\" != 1 ]; then T=$(mktemp -d /Applications/.deadfall-XXXXXX)", "trap \"rm -f \(marker); rm -rf \\\"$T\\\"\" EXIT",
                      "/usr/bin/ditto --noacl \(bundle) \"$T/new.app\"",
                      "chown -R root:wheel \"$T/new.app\"", "chmod -R -N \"$T/new.app\"", "chmod -R go-w \"$T/new.app\"",
                      "/usr/bin/codesign --verify --strict -R=\(shellQuote(appRequirement)) \"$T/new.app\" || { echo 'The app failed its signature check, so the helper was not installed.' >&2; exit 1; }",
                      "mv \(bundle) \"$T/old.app\"",
                      "mv \"$T/new.app\" \(bundle) || { mv \"$T/old.app\" \(bundle); exit 1; }; fi"]
        }
        return lines + [
            "if [ -L \(incidents) ]; then rm -f \(incidents); fi",
            "touch \(incidents)", "chown root:wheel \(incidents)", "chmod 600 \(incidents)", "chmod -N \(incidents)", "chmod +a \(reader) \(incidents)",
            // A Mac that has never had a privileged helper has no folder for one yet. One that has keeps it as it is.
            "[ -d \(tools) ] || install -d -m 1755 -o root -g wheel \(tools)",
            // Copy first, then verify the root-owned copy: nothing can change it after the check.
            "install -m 755 -o root -g wheel \(shellQuote(helper)) \(Paths.daemonBinary)",
            "/usr/bin/codesign --verify --strict -R=\(shellQuote(requirement)) \(Paths.daemonBinary) || { rm -f \(Paths.daemonBinary) \(marker); echo 'The helper failed its signature check and was not installed.' >&2; exit 1; }",
            "printf '%s' '\(plist.base64EncodedString())' | /usr/bin/base64 -D > \(Paths.daemonPlist)",
            "chown root:wheel \(Paths.daemonPlist)", "chmod 644 \(Paths.daemonPlist)",
            "/usr/bin/plutil -lint \(Paths.daemonPlist) >/dev/null",
            "printf '%s' '\(settings.base64EncodedString())' | /usr/bin/base64 -D > \(copy)",
            "chown root:wheel \(copy)", "chmod 600 \(copy)", "chmod -N \(copy)", "chmod +a \(reader) \(copy)",
            "launchctl bootout system/\(Paths.daemonLabel) 2>/dev/null || true",
            // bootout can return while the old helper is still exiting, and bootstrap fails until it's gone: an update
            // from 0.9.0 did. Up to 15 seconds.
            Self.untilGone,
            "launchctl bootstrap system \(Paths.daemonPlist)",
            "rm -f \(marker)",
        ]
    }

    nonisolated static let untilGone = "i=0; while launchctl print system/\(Paths.daemonLabel) >/dev/null 2>&1 && [ $i -lt 30 ]; do sleep 0.5; i=$((i+1)); done"

    /// The code requirement installed code must meet: same Apple developer team as this app, and its own identifier
    /// (the helper's, or the app's). An ad-hoc build has no team, so it is pinned to that code's exact hash.
    nonisolated static func helperRequirement(_ helper: URL, identifier: String = Paths.daemonLabel) -> String? {
        var code: SecStaticCode?, info: CFDictionary?
        guard let mine = Engine.ownInfo, SecStaticCodeCreateWithPath(helper as CFURL, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let theirs = info as? [String: Any] else { return nil }
        if let team = mine[kSecCodeInfoTeamIdentifier as String] as? String, team.allSatisfy({ $0.isLetter || $0.isNumber }) {
            return "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
        }
        guard let cdhash = theirs[kSecCodeInfoUnique as String] as? Data else { return nil }
        return "cdhash H\"\(cdhash.map { String(format: "%02x", $0) }.joined())\""
    }

    func turnOff(removeDecoys: Bool) async {
        guard await lock.unlock("turn off protection") else { return }
        busy = true
        defer { busy = false }
        let marker = shellQuote(Paths.applying.path)
        let r = await runAsAdmin([
            "echo > \(marker)",
            "launchctl bootout system/\(Paths.daemonLabel) 2>/dev/null || true",
            Self.untilGone,                 // still running, it would see its own files go, the marker among them
            "rm -f \(Paths.daemonPlist) \(Paths.daemonBinary) \(shellQuote(Paths.rootSettings.path)) \(marker)",
        ])
        if r.ok && removeDecoys { decoys.forEach { $0.remove() } }
        poll()
    }

    /// Settings › About › Uninstall: the helper, its startup file, its system folder and log, the decoys, then the app.
    /// Your scan history and quarantine stay in ~/Library/Application Support/Deadfall. Returns whether it went.
    func uninstall() async -> Bool {
        guard await lock.unlock("uninstall Deadfall") else { return false }
        busy = true
        defer { busy = false }
        let r = await runAsAdmin(Self.uninstallLines(app: Bundle.main.bundlePath))
        guard r.ok else {
            if !r.err.contains("-128") { message = "Deadfall wasn't uninstalled: \(r.err.trimmingCharacters(in: .whitespacesAndNewlines))" }
            return false
        }
        decoys.forEach { $0.remove() }
        return true
    }

    /// Uninstall's root script. The marker first, as Turn off writes it, so the helper knows this is you; the app last,
    /// so a step that fails leaves it there to try again.
    nonisolated static func uninstallLines(app: String) -> [String] {
        let dir = shellQuote(Paths.systemSupport.path), marker = shellQuote(Paths.applying.path)
        return [
            "set -e",
            "if [ -d \(dir) ]; then echo > \(marker); fi",
            "launchctl bootout system/\(Paths.daemonLabel) 2>/dev/null || true",
            untilGone,
            "rm -f \(Paths.daemonPlist) \(Paths.daemonBinary) \(shellQuote(Diagnostics.helperLog.path))",
            "rm -rf \(dir)",                                    // root's settings, the catch log and the marker with it
        ] + (app.hasSuffix(".app") ? ["rm -rf \(shellQuote(app))"] : [])
    }

    /// Removes a decoy and, while protection is on, applies settings right away: the helper would otherwise go on
    /// watching its spot, and a real file put there later would trip it.
    func removeDecoy(_ d: Decoy) async {
        d.remove()
        tripwire.customDecoys.removeAll { $0.id == d.id }
        if needsApply { await turnOn() }
    }

    func restartHelper() async {
        guard await lock.unlock("restart its helper") else { return }
        busy = true
        defer { busy = false }
        let marker = shellQuote(Paths.applying.path)
        // kickstart can't start a helper macOS has unloaded, which an Apply that stopped halfway leaves: then it's loaded again.
        let r = await runAsAdmin(["echo > \(marker)", "launchctl kickstart -k system/\(Paths.daemonLabel) || launchctl bootstrap system \(Paths.daemonPlist); R=$?",
                                  "rm -f \(marker)", "exit $R"])
        message = r.ok || r.err.contains("-128") ? nil
            : "The helper didn't start. If Deadfall is switched off in System Settings › General › Login Items, switch it on. If not, turn protection off and on."
        poll()
    }

    func openFullDiskAccess() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: Paths.daemonBinary)])
    }

    /// Moves every catch out of the list into a dated, compressed archive in Deadfall's system folder. It takes your
    /// password, so nothing running as you can wipe the record of what it did. Anything still frozen is decided first.
    func clearCatches() async {
        if let still = open.first(where: { Self.stopped($0.pid) }) {
            message = "\(appName(still.exe)) is still frozen. End it or let it continue first, then clear the list."
            return
        }
        guard await lock.unlock("clear the list of catches") else { return }
        let stamp = ISO8601DateFormatter().string(from: .now).replacingOccurrences(of: ":", with: "-")
        let marker = shellQuote(Paths.applying.path), log = shellQuote(Paths.incidents.path)
        let archive = shellQuote(Paths.systemSupport.appending(path: "incidents-\(stamp).jsonl").path)
        clearing = true
        let r = await runAsAdmin(Self.clearLines(log: log, archive: archive, marker: marker, reader: Self.reader))
        clearing = false
        guard r.ok else {
            if !r.err.contains("-128") { message = "The list wasn't cleared: \(r.err)" }      // -128: you cancelled the password
            return
        }
        // Caught while the password dialog was open, so it went into the archive; it's still frozen, so it stays listed.
        let still = open.filter { Self.stopped($0.pid) }
        resolutions = [:]
        UserDefaults.standard.set(resolutions, forKey: "resolutions")
        incidentsSize = -1          // it shrank because you asked, not because something cut it
        message = nil
        poll()
        incidents += still.filter { s in !incidents.contains { $0.id == s.id } }
    }

    /// Clear all's root script, paths already quoted. A catch the helper records while it runs lands in a new log,
    /// which `touch` keeps: emptying the log there would lose that catch, with its program still frozen.
    nonisolated static func clearLines(log: String, archive: String, marker: String, reader: String) -> [String] {
        ["echo > \(marker)", "/bin/mv \(log) \(archive)", "/usr/bin/gzip -f \(archive)", "/usr/bin/touch \(log)",
         "/bin/chmod 600 \(log) \(archive).gz", "/bin/chmod -N \(log) \(archive).gz", "/bin/chmod +a \(reader) \(log) \(archive).gz", "/bin/rm -f \(marker)"]
    }

    /// The access-list entry that lets you, and no other account, read what the helper writes as root: the catch log and
    /// its archives, and the settings copy (your guards and trusted apps). Quoted for the shell.
    nonisolated static var reader: String { shellQuote(NSUserName() + " allow read") }

    /// Whether a process is paused (SIGSTOP) right now.
    nonisolated static func stopped(_ pid: Int32) -> Bool {
        var info = proc_bsdinfo()
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 else { return false }
        return info.pbi_status == UInt32(SSTOP)
    }

    // MARK: Respond

    /// Whether the program caught is still there to answer for. A catch stays listed after a restart, and by then its
    /// number, or its group's, can belong to another program: only a process that started before the catch counts,
    /// so one that deleted its own file, or was let go behind your back, still does.
    nonisolated static func stillCaught(_ i: Incident) -> Bool {
        func before(_ pid: Int32) -> Bool {
            var kp = kinfo_proc(), size = MemoryLayout<kinfo_proc>.size, mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
            guard pid > 1, sysctl(&mib, 4, &kp, &size, nil, 0) == 0, size > 0 else { return false }
            let t = kp.kp_proc.p_un.__p_starttime
            return Double(t.tv_sec) + Double(t.tv_usec) / 1e6 < i.date.timeIntervalSince1970 + 1        // the catch's time is to the second
        }
        switch i.scope {
        case "scripts": return true         // ended by name, not by number
        case "group":
            var pids = [pid_t](repeating: 0, count: 4096)
            let n = Int(proc_listpids(UInt32(PROC_PGRP_ONLY), UInt32(bitPattern: i.pgid), &pids, Int32(pids.count * MemoryLayout<pid_t>.size)))
            return i.pgid > 1 && pids.prefix(max(n, 0) / MemoryLayout<pid_t>.size).contains(where: before)
        default: return before(i.pid)
        }
    }

    func resolve(_ i: Incident, end: Bool) async {
        // Gone, its number taken by another program since: nothing is signalled, and nothing is ended as root.
        guard Self.stillCaught(i) else { return settle(i.id, as: "gone") }
        // Letting it go always asks, lock or not: it's what a program clicking buttons for malware would press.
        if !end {
            // Until it reopens, this copy is a stranger to the helper, which would take its Let it continue for tampering.
            if reopenPending {
                message = Self.reopenWait
                notify("Deadfall has to reopen first", Self.reopenWait, info: ["show": "realtime"])
                return
            }
            guard await lock.unlock("let a frozen program continue", always: true) else { return }
        }
        let sig = end ? SIGKILL : SIGCONT
        var rc: Int32
        switch i.scope {
        case "group": rc = killpg(i.pgid, sig)
        case "scripts":
            rc = 0
            // Only the scripts the helper paused: never every AppleScript running on the Mac, nor one another undecided catch
            // holds (a stealer's own prompt, or one in a group it froze). A decided catch whose program is paused again was
            // caught again, and the newer catch decides it.
            let others = open.filter { $0.id != i.id && resolutions[$0.id] == nil && Self.stillCaught($0) }
            let heldPids = Set(others.flatMap { [$0.pid] + ($0.family ?? []).map(\.pid) }), heldGroups = Set(others.map(\.pgid).filter { $0 > 1 })
            for p in sh("/usr/bin/pgrep", ["-x", "osascript"]).out.split(separator: "\n").compactMap({ Int32($0) })
            where isStopped(p) && !heldPids.contains(p) && !heldGroups.contains(getpgid(p)) {
                kill(p, sig)
            }
        default: rc = kill(i.pid, sig)
        }
        let err = rc == 0 ? 0 : errno
        if err == EPERM {
            let target = i.scope == "group" ? "-- -\(i.pgid)" : "\(i.pid)"
            _ = await runAsAdmin(["kill -\(end ? 9 : 19) \(target)"])
        }
        settle(i.id, as: err == ESRCH ? "gone" : (end ? "ended" : "resumed"))
        if !end { await remember(i) }
    }

    nonisolated static func runsScriptsNote(_ app: String) -> String {
        "\(app) lets any script run as it (a setting its developer left on), so trusting it would trust those scripts too. It wasn't trusted. "
            + "If it keeps reading one of Deadfall's decoys for itself, turn that decoy off in Tripwire settings."
    }

    nonisolated static let rememberNote = "Letting it continue asks for your password once, so Deadfall remembers this app."

    /// Whether allowing this catch would ask for your password: a download the first-run check stopped, whose build
    /// the helper doesn't know yet.
    func asksToRemember(_ i: Incident) -> Bool {
        guard let c = i.rememberable, state != .off else { return false }
        return !(inForce?.approved ?? []).contains(c)
    }

    /// Lets a download the first-run check stopped run from now on: that exact build, by its code hash. The helper only
    /// learns it when settings are applied, so they're applied right away, with one password, not left for later.
    func remember(_ i: Incident) async {
        guard asksToRemember(i), let c = i.rememberable else { return }
        if busy {
            message = "\(appName(i.exe)) will be paused again the next time it opens. Allow it again once Deadfall has finished applying your settings."
            return
        }
        if !(tripwire.approved ?? []).contains(c) { tripwire.approved = (tripwire.approved ?? []) + [c] }
        await turnOn()
        if message == "Cancelled." {
            message = "\(appName(i.exe)) will be paused again the next time it opens, until you apply your settings."
        }
    }

    func settle(_ id: String, as how: String) {
        resolutions[id] = how
        UserDefaults.standard.set(resolutions, forKey: "resolutions")
    }

    // MARK: Download watch

    private func configureDownloadWatch() {
        downloadWatch?.cancel()
        downloadWatch = nil
        guard watchDownloads else { return }
        let fd = Darwin.open(Paths.home.appending(path: "Downloads").path, O_EVTONLY)
        guard fd >= 0 else { return }
        let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename], queue: .main)
        var pending: DispatchWorkItem?
        src.setEventHandler { [weak self] in
            pending?.cancel()
            let work = DispatchWorkItem { Task { @MainActor in await self?.checkDownloads() } }
            pending = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 2, execute: work)   // let the download finish writing
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        downloadWatch = src
    }

    private func checkDownloads() async {
        let since = lastDownloadCheck
        lastDownloadCheck = .now
        let dir = Paths.home.appending(path: "Downloads")
        let keys: Set<URLResourceKey> = [.contentModificationDateKey, .creationDateKey, .attributeModificationDateKey]
        let partial = ["download", "crdownload", "part", "partial"]
        let fresh = ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: Array(keys))) ?? []).filter { url in
            guard !partial.contains(url.pathExtension.lowercased()), let v = try? url.resourceValues(forKeys: keys) else { return false }
            return [v.contentModificationDate, v.creationDate, v.attributeModificationDate].contains { ($0 ?? .distantPast) > since }
        }
        guard !fresh.isEmpty else { return }
        let found = await Engine.scan(fresh, deepApps: true, clamAV: false, cancel: Engine.Cancel()) { _ in }.findings
        // The drill's own two files, by exact path and only around a drill: listed while they exist, never alerted.
        let drill = AppModel.current?.drill.quiet == true ? Drill.downloads : []
        let serious = found.filter { $0.severity >= .medium && !(drill.contains($0.path) && !FileManager.default.fileExists(atPath: $0.path)) }
        downloadFindings.insert(contentsOf: serious, at: 0)
        for f in serious where !drill.contains(f.path) { notify("Threat in a new download", "\(f.fileName): \(f.name)") }
        Telemetry.shared.found(serious)
    }
}

/// Whether macOS lets Deadfall send critical alerts, which break through Focus and mute. Only an entitlement Apple grants turns it on.
@MainActor var criticalAlertsAllowed = false

/// `caught` plays the alarm sound chosen in Tripwire settings, for something Deadfall froze or ended.
/// `critical` marks it Critical, and sends it as a critical alert, through Focus and mute, if macOS ever allows them.
/// `category` and `info` let a click or a button on the notification come back to Deadfall (AppDelegate).
@MainActor func notify(_ title: String, _ body: String, caught: Bool = false, critical: Bool = false, category: String = "", info: [String: String] = [:]) {
    let c = notification(title, body, critical: critical, category: category, info: info)
    if critical && criticalAlertsAllowed {
        // Limit: untested until Apple grants com.apple.developer.usernotifications.critical-alerts and the app is signed with it
        c.interruptionLevel = .critical
        c.sound = Alarm.mayChime() ? .criticalSoundNamed(UNNotificationSoundName(Alarm.soundFile(Tripwire.saved.sound)), withAudioVolume: 1) : nil
    } else if caught {
        Alarm.playSound()       // Deadfall plays it itself, so the sound you picked plays whichever it is, Apple's or Deadfall's
    } else {
        c.sound = Alarm.mayChime() ? .default : nil
    }
    UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
}

nonisolated func notification(_ title: String, _ body: String, critical: Bool, category: String, info: [String: String]) -> UNMutableNotificationContent {
    let c = UNMutableNotificationContent()
    c.title = title
    if critical { c.subtitle = "Critical" }
    c.body = body
    c.categoryIdentifier = category
    c.userInfo = info
    return c
}
