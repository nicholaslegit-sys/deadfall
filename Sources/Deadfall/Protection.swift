import Foundation
import Observation
import UserNotifications
import AppKit
import Security

// MARK: - Decoys

/// Bait files placed exactly where infostealers look, in apps this Mac doesn't use,
/// so nothing legitimate ever opens them.
struct Decoy: Identifiable, Codable, Hashable {
    enum Content: String, Codable, CaseIterable {
        case logins, cookies, localState, wallet, electrum, aws, ssh, kube, gh, gcloud, ledger, leveldb, telegram, bitcoin, secrets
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
    var conflicts: Bool { owners.contains { FileManager.default.fileExists(atPath: $0) } }
    var ours: Bool { Self.created.contains(path) }
    /// Whether turning protection on places it: its app isn't here and no real file is in the way.
    var placeable: Bool { !conflicts && (ours || !FileManager.default.fileExists(atPath: path)) }
    /// A canary key only makes sense where real keys of that kind live.
    var takesCanary: Bool { content == .aws || content == .kube }

    static var created: Set<String> { Set(UserDefaults.standard.stringArray(forKey: "decoysCreated") ?? []) }
    static func canary(_ id: String) -> String? { Tripwire.saved.canaries[id] }

    static let catalog: [Decoy] = {
        let arc = "Library/Application Support/Arc/User Data/", support = "Library/Application Support/"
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
                  relativePath: ".aws/credentials", owners: tool("aws"), content: .aws),
            .init(id: "ssh", label: "Old SSH private key", symbol: "terminal.fill", group: "Developer keys",
                  relativePath: ".ssh/id_rsa_legacy", content: .ssh),
            .init(id: "kube", label: "Kubernetes config", symbol: "helm", group: "Developer keys",
                  relativePath: ".kube/config", owners: tool("kubectl") + ["/Applications/Docker.app", "/Applications/OrbStack.app"], content: .kube),
            .init(id: "gh", label: "GitHub CLI token", symbol: "chevron.left.forwardslash.chevron.right", group: "Developer keys",
                  relativePath: ".config/gh/hosts.yml", owners: tool("gh"), content: .gh),
            .init(id: "gcloud", label: "Google Cloud credentials", symbol: "cloud.sun.fill", group: "Developer keys",
                  relativePath: ".config/gcloud/application_default_credentials.json", owners: tool("gcloud"), content: .gcloud),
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
            let secret: [Content] = [.ssh, .aws, .kube, .gh, .gcloud, .secrets]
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
    let title: String
    let detail: String
    let pid: Int32
    let pgid: Int32
    let scope: String
    let exe: String
    let team: String
    let platform: Bool
    let target: String
    let action: String

    var date: Date { ISO8601DateFormatter().date(from: time) ?? .distantPast }
    var level: Severity { Severity(daemon: severity) }
    var frozen: Bool { action == "frozen" }
}

// MARK: - Real-time protection

@Observable @MainActor
final class Protection {
    enum State: Equatable { case off, starting, on, needsAccess, failed(String) }

    var state = State.off
    var incidents: [Incident] = []
    var resolutions: [String: String] = UserDefaults.standard.dictionary(forKey: "resolutions") as? [String: String] ?? [:]
    var busy = false
    var message: String?
    var downloadFindings: [Finding] = []
    var watchDownloads = UserDefaults.standard.object(forKey: "watchDownloads") as? Bool ?? true {
        didSet { UserDefaults.standard.set(watchDownloads, forKey: "watchDownloads"); configureDownloadWatch() }
    }

    var tripwire = Tripwire.saved { didSet { tripwire.save() } }
    var decoys: [Decoy] { Decoy.catalog + tripwire.customDecoys }
    var enabledDecoys: [Decoy] { decoys.filter { !tripwire.disabledDecoys.contains($0.id) } }
    var activeDecoys: [Decoy] { decoys.filter { $0.ours && !$0.conflicts && FileManager.default.fileExists(atPath: $0.path) } }
    var open: [Incident] { incidents.filter { $0.frozen && resolutions[$0.id] == nil } }
    /// The helper's arguments as installed, read from its LaunchDaemon plist.
    private(set) var installedArgs: [String] = []
    /// Settings changed since the helper was installed; applying them asks for the password once.
    var needsApply: Bool {
        guard state != .off else { return false }
        let placed = enabledDecoys.filter(\.placeable).map(\.path)
        return installedArgs != Self.baseArgs + tripwire.helperArgs(decoys: placed)
    }
    private static var baseArgs: [String] {
        [Paths.daemonBinary, "--home", Paths.home.path, "--uid", String(getuid()), "--bundle", Bundle.main.bundleIdentifier ?? "local.deadfall.app"]
    }

    private var seen = Set<String>()
    private var incidentsSize = -1
    private var timer: Timer?
    private var downloadWatch: DispatchSourceFileSystemObject?
    private var lastDownloadCheck = Date()

    init() {
        poll()
        seen = Set(incidents.map(\.id))
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.poll() }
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

    /// Lets an app read decoys and guarded files from now on, pinned to whoever signed it.
    func trust(_ i: Incident) {
        let path = TrustedApp.owner(of: i.exe)
        guard !trusts(i) else { return }
        tripwire.trusted.append(TrustedApp.from(path) ?? TrustedApp(path: path, team: i.team))
    }

    func trusts(_ i: Incident) -> Bool { tripwire.trusted.contains { $0.path == TrustedApp.owner(of: i.exe) } }

    // MARK: Status

    func poll() {
        let fm = FileManager.default
        if !fm.fileExists(atPath: Paths.daemonPlist) {
            state = .off
        } else if let d = try? Data(contentsOf: Paths.daemonStatus),
                  let s = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            switch s["state"] as? String {
            case "running": state = .on
            case "needs-full-disk-access": state = .needsAccess
            case "starting": state = .starting
            default: state = .failed(s["message"] as? String ?? "The helper stopped unexpectedly.")
            }
        } else {
            state = .starting
        }
        installedArgs = (NSDictionary(contentsOfFile: Paths.daemonPlist)?["ProgramArguments"] as? [String]) ?? []

        let size = (try? fm.attributesOfItem(atPath: Paths.incidents.path)[.size] as? Int) ?? 0
        guard size != incidentsSize else { return }
        incidentsSize = size
        guard let text = try? String(contentsOf: Paths.incidents, encoding: .utf8) else { return }
        let decoder = JSONDecoder()
        let all = text.split(separator: "\n").compactMap { try? decoder.decode(Incident.self, from: Data($0.utf8)) }
        // The helper ended a frozen process nobody answered for: that's the earlier incident's outcome, not news.
        for m in all where m.rule == "auto-end" && resolutions[m.target] == nil { settle(m.target, as: "auto-ended") }
        incidents = all.filter { $0.rule != "auto-end" }.reversed()
        let fresh = incidents.filter { !seen.contains($0.id) && $0.level >= .medium }
        seen.formUnion(incidents.map(\.id))
        let (alerts, extra) = Self.burst(fresh.count)
        var alarmed = false
        for i in fresh.prefix(alerts) {
            // A critical catch must not hide behind Focus: without critical alerts, it gets the full-screen alarm.
            let critical = i.level == .critical
            if i.frozen && resolutions[i.id] == nil && (tripwire.alarm == .fullScreen || critical && !criticalAlertsAllowed) {
                if !alarmed { Alarm.show(i, protection: self) }      // one at a time; the rest wait in the app
                alarmed = true
            } else {
                let caught = i.frozen || i.action == "ended"
                notify(i.title, i.frozen ? "Deadfall froze it. Open Deadfall to decide what happens next."
                                : caught ? "Deadfall ended it. " + i.detail : i.detail, caught: caught, critical: critical)
            }
            Integrations.shared.report(.init(title: i.title, detail: i.detail, program: i.exe, rule: i.rule, severity: i.severity,
                                             action: i.action, date: i.date))
        }
        if extra > 0 {
            let title = extra == 1 ? "One more catch" : "\(extra) more catches"
            notify(title, "They came all at once, so they're grouped. Open Deadfall to see each one.")
            Integrations.shared.report(.init(title: title, detail: "Grouped because they came all at once. Open Deadfall to see each one.",
                                             program: "", rule: "burst", severity: "high", action: "", date: .now))
        }
    }

    /// How many catches from one check get their own alert, and how many are grouped into one.
    nonisolated static func burst(_ n: Int) -> (alerts: Int, grouped: Int) { (min(n, 3), max(0, n - 3)) }

    // MARK: Install

    func turnOn() async {
        busy = true; message = nil
        defer { busy = false }
        do {
            let lines = try Self.installScript(tripwire)
            let r = await runAsAdmin(lines)
            if !r.ok { message = r.err.contains("-128") ? "Cancelled." : r.err.trimmingCharacters(in: .whitespacesAndNewlines) }
        } catch { message = error.localizedDescription }
        poll()
    }

    struct Problem: LocalizedError { let errorDescription: String? }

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
        // The plist travels inside the script, never through a file another process could swap
        // while the password dialog is open; base64 keeps it free of shell metacharacters.
        guard let plistData = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
              let requirement = helperRequirement(helper) else {
            throw Problem(errorDescription: "Couldn't read the helper's code signature. Rebuild with scripts/build.sh.")
        }
        let dir = shellQuote(Paths.systemSupport.path)
        let incidents = shellQuote(Paths.incidents.path)
        return [
            "set -e",
            "mkdir -p \(dir)", "chown root:wheel \(dir)", "chmod 755 \(dir)",
            "if [ -L \(incidents) ]; then rm -f \(incidents); fi",
            "touch \(incidents)", "chown root:wheel \(incidents)", "chmod 644 \(incidents)",
            // Copy first, then verify the root-owned copy: nothing can change it after the check.
            "install -m 755 -o root -g wheel \(shellQuote(helper.path)) \(Paths.daemonBinary)",
            "/usr/bin/codesign --verify --strict -R=\(shellQuote(requirement)) \(Paths.daemonBinary) || { rm -f \(Paths.daemonBinary); echo 'The helper failed its signature check and was not installed.' >&2; exit 1; }",
            "printf '%s' '\(plistData.base64EncodedString())' | /usr/bin/base64 -D > \(Paths.daemonPlist)",
            "chown root:wheel \(Paths.daemonPlist)", "chmod 644 \(Paths.daemonPlist)",
            "/usr/bin/plutil -lint \(Paths.daemonPlist) >/dev/null",
            "launchctl bootout system/\(Paths.daemonLabel) 2>/dev/null || true",
            "launchctl bootstrap system \(Paths.daemonPlist)",
        ]
    }

    /// The code requirement the installed helper must meet: same Apple developer team as this app and the
    /// helper's own identifier. An ad-hoc build has no team, so it is pinned to the helper's exact code hash.
    nonisolated static func helperRequirement(_ helper: URL) -> String? {
        func info(_ code: SecStaticCode) -> [String: Any]? {
            var d: CFDictionary?
            guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &d) == errSecSuccess else { return nil }
            return d as? [String: Any]
        }
        var me: SecCode?, meStatic: SecStaticCode?, helperCode: SecStaticCode?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me, SecCodeCopyStaticCode(me, [], &meStatic) == errSecSuccess, let meStatic,
              SecStaticCodeCreateWithPath(helper as CFURL, [], &helperCode) == errSecSuccess, let helperCode,
              let mine = info(meStatic), let theirs = info(helperCode) else { return nil }
        if let team = mine[kSecCodeInfoTeamIdentifier as String] as? String, team.allSatisfy({ $0.isLetter || $0.isNumber }) {
            return "anchor apple generic and identifier \"\(Paths.daemonLabel)\" and certificate leaf[subject.OU] = \"\(team)\""
        }
        guard let cdhash = theirs[kSecCodeInfoUnique as String] as? Data else { return nil }
        return "cdhash H\"\(cdhash.map { String(format: "%02x", $0) }.joined())\""
    }

    func turnOff(removeDecoys: Bool) async {
        busy = true
        defer { busy = false }
        let r = await runAsAdmin([
            "launchctl bootout system/\(Paths.daemonLabel) 2>/dev/null || true",
            "rm -f \(Paths.daemonPlist) \(Paths.daemonBinary)",
        ])
        if r.ok && removeDecoys { decoys.forEach { $0.remove() } }
        poll()
    }

    func restartHelper() async {
        _ = await runAsAdmin(["launchctl kickstart -k system/\(Paths.daemonLabel)"])
        poll()
    }

    func openFullDiskAccess() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: Paths.daemonBinary)])
    }

    // MARK: Respond

    func resolve(_ i: Incident, end: Bool) async {
        let sig = end ? SIGKILL : SIGCONT
        var rc: Int32
        switch i.scope {
        case "group": rc = killpg(i.pgid, sig)
        case "scripts":
            rc = 0
            for p in sh("/usr/bin/pgrep", ["-x", "osascript"]).out.split(separator: "\n").compactMap({ Int32($0) }) { kill(p, sig) }
        default: rc = kill(i.pid, sig)
        }
        let err = rc == 0 ? 0 : errno
        if err == EPERM {
            let target = i.scope == "group" ? "-- -\(i.pgid)" : "\(i.pid)"
            _ = await runAsAdmin(["kill -\(end ? 9 : 19) \(target)"])
        }
        settle(i.id, as: err == ESRCH ? "gone" : (end ? "ended" : "resumed"))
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
        let serious = found.filter { $0.severity >= .medium }
        downloadFindings.insert(contentsOf: serious, at: 0)
        for f in serious { notify("Threat in a new download", "\(f.fileName): \(f.name)") }
    }
}

/// Whether macOS lets Deadfall send critical alerts, which break through Focus and mute. Only an entitlement Apple grants turns it on.
@MainActor var criticalAlertsAllowed = false

/// `caught` plays the alarm sound chosen in Tripwire settings, for something Deadfall froze or ended.
/// `critical` sends it as a critical alert when macOS allows them; until then the caller shows the full-screen alarm instead.
@MainActor func notify(_ title: String, _ body: String, caught: Bool = false, critical: Bool = false) {
    let c = UNMutableNotificationContent()
    c.title = title
    c.body = body
    if critical && criticalAlertsAllowed {
        // ponytail: untested until Apple grants com.apple.developer.usernotifications.critical-alerts and the app is signed with it
        c.interruptionLevel = .critical
        c.sound = Alarm.mayChime() ? .criticalSoundNamed(UNNotificationSoundName(Alarm.soundFile(Tripwire.saved.sound)), withAudioVolume: 1) : nil
    } else if caught {
        Alarm.playSound()       // Deadfall plays it itself, so the sound you picked plays whichever it is, Apple's or Deadfall's
    } else {
        c.sound = Alarm.mayChime() ? .default : nil
    }
    UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
}
