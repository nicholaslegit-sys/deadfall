import Foundation
import Observation
import UserNotifications
import AppKit
import Security

// MARK: - Decoys

/// Bait files placed exactly where infostealers look, in apps this Mac doesn't use,
/// so nothing legitimate ever opens them.
struct Decoy: Identifiable {
    enum Content { case logins, cookies, localState, wallet, electrum, aws, ssh }

    let id: String
    let label: String
    let symbol: String
    let relativePath: String
    let owner: String?          // installing this app would make the decoy collide with real data
    let content: Content

    var path: String { Paths.home.path + "/" + relativePath }
    var conflicts: Bool { owner.map { FileManager.default.fileExists(atPath: $0) } ?? false }

    static let all: [Decoy] = [
        .init(id: "arc-logins", label: "Arc saved passwords", symbol: "key.fill",
              relativePath: "Library/Application Support/Arc/User Data/Default/Login Data", owner: "/Applications/Arc.app", content: .logins),
        .init(id: "arc-cookies", label: "Arc cookies", symbol: "globe",
              relativePath: "Library/Application Support/Arc/User Data/Default/Cookies", owner: "/Applications/Arc.app", content: .cookies),
        .init(id: "arc-key", label: "Arc encryption key", symbol: "lock.fill",
              relativePath: "Library/Application Support/Arc/User Data/Local State", owner: "/Applications/Arc.app", content: .localState),
        .init(id: "yandex-logins", label: "Yandex saved passwords", symbol: "key.fill",
              relativePath: "Library/Application Support/Yandex/YandexBrowser/Default/Ya Passman Data", owner: "/Applications/Yandex.app", content: .logins),
        .init(id: "exodus", label: "Exodus wallet seed", symbol: "bitcoinsign.circle.fill",
              relativePath: "Library/Application Support/Exodus/exodus.wallet/seed.seco", owner: "/Applications/Exodus.app", content: .wallet),
        .init(id: "electrum", label: "Electrum wallet", symbol: "bitcoinsign.circle",
              relativePath: ".electrum/wallets/default_wallet", owner: "/Applications/Electrum.app", content: .electrum),
        .init(id: "aws", label: "AWS access keys", symbol: "cloud.fill",
              relativePath: ".aws/credentials", owner: "/opt/homebrew/bin/aws", content: .aws),
        .init(id: "ssh", label: "Old SSH private key", symbol: "terminal.fill",
              relativePath: ".ssh/id_rsa_legacy", owner: nil, content: .ssh),
    ]

    func data() -> Data? {
        func rand(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }
        func token(_ n: Int, _ alphabet: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") -> String {
            String((0..<n).map { _ in alphabet.randomElement()! })
        }
        let words = ["orbit", "lantern", "maple", "copper", "violet", "harbor", "tundra", "ember", "quartz", "falcon",
                     "meadow", "signal", "willow", "cobalt", "summit", "pebble"]
        switch content {
        case .logins, .cookies: return nil        // written as SQLite by create()
        case .localState:
            return try? JSONSerialization.data(withJSONObject: [
                "os_crypt": ["encrypted_key": "RFBBUEk" + rand(220).base64EncodedString()],
                "profile": ["info_cache": ["Default": ["name": "Personal", "user_name": "j.ellis@example.com"]]]])
        case .wallet: return rand(4096)
        case .electrum:
            return try? JSONSerialization.data(withJSONObject: [
                "seed_version": 59, "wallet_type": "standard", "use_encryption": false,
                "keystore": ["type": "bip32", "seed": (0..<12).map { _ in words.randomElement()! }.joined(separator: " "),
                             "xprv": "xprv9s21ZrQH143K" + token(95, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")]])
        case .aws:
            return Data("""
            [default]
            aws_access_key_id = AKIA\(token(16))
            aws_secret_access_key = \(rand(30).base64EncodedString())
            region = us-east-1

            """.utf8)
        case .ssh:
            let body = rand(1200).base64EncodedString(options: .lineLength64Characters)
            return Data("-----BEGIN OPENSSH PRIVATE KEY-----\n\(body)\n-----END OPENSSH PRIVATE KEY-----\n".utf8)
        }
    }

    /// Creates the decoy unless a real file is already there. Returns whether the decoy exists afterwards.
    @discardableResult
    func create() -> Bool {
        let fm = FileManager.default
        let url = URL(fileURLWithPath: path)
        var ours = Set(UserDefaults.standard.stringArray(forKey: "decoysCreated") ?? [])
        if fm.fileExists(atPath: path) { return ours.contains(path) }       // never overwrite real data
        try? fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        switch content {
        case .logins:
            writeSQLite(url, ["CREATE TABLE logins(origin_url TEXT, username_value TEXT, password_value BLOB, date_created INTEGER)"],
                        rows: [("https://accounts.google.com/", "j.ellis@example.com"), ("https://www.coinbase.com/", "jellis"),
                               ("https://github.com/login", "jellis-dev")].map { site, user in
                            ("INSERT INTO logins VALUES(?,?,?,?)", [site, user, Data("v10".utf8) + Data((0..<32).map { _ in UInt8.random(in: 0...255) }), 13_380_000_000_000_000])
                        })
        case .cookies:
            writeSQLite(url, ["CREATE TABLE cookies(host_key TEXT, name TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER)"],
                        rows: [".google.com", ".coinbase.com", ".github.com"].map { host in
                            ("INSERT INTO cookies VALUES(?,?,?,?,?)", [host, "session", Data("v10".utf8) + Data((0..<48).map { _ in UInt8.random(in: 0...255) }), "/", 13_400_000_000_000_000])
                        })
        default:
            guard let d = data() else { return false }
            fm.createFile(atPath: path, contents: d, attributes: [.posixPermissions: content == .ssh ? 0o600 : 0o644])
        }
        guard fm.fileExists(atPath: path) else { return false }
        ours.insert(path)
        UserDefaults.standard.set(Array(ours), forKey: "decoysCreated")
        return true
    }

    func remove() {
        var ours = Set(UserDefaults.standard.stringArray(forKey: "decoysCreated") ?? [])
        guard ours.contains(path) else { return }
        try? FileManager.default.removeItem(atPath: path)
        ours.remove(path)
        UserDefaults.standard.set(Array(ours), forKey: "decoysCreated")
    }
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

    let decoys = Decoy.all
    var activeDecoys: [Decoy] { decoys.filter { FileManager.default.fileExists(atPath: $0.path) && !$0.conflicts } }
    var open: [Incident] { incidents.filter { $0.frozen && resolutions[$0.id] == nil } }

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
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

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

        let size = (try? fm.attributesOfItem(atPath: Paths.incidents.path)[.size] as? Int) ?? 0
        guard size != incidentsSize else { return }
        incidentsSize = size
        guard let text = try? String(contentsOf: Paths.incidents, encoding: .utf8) else { return }
        let decoder = JSONDecoder()
        incidents = text.split(separator: "\n").compactMap { try? decoder.decode(Incident.self, from: Data($0.utf8)) }.reversed()
        for i in incidents where !seen.contains(i.id) {
            seen.insert(i.id)
            if i.level >= .medium { notify(i.title, i.frozen ? "Deadfall froze it. Open Deadfall to decide what happens next." : i.detail) }
        }
    }

    // MARK: Install

    func turnOn() async {
        busy = true; message = nil
        defer { busy = false }
        let placed = decoys.filter { !$0.conflicts && $0.create() }.map(\.path)
        guard let helper = Bundle.main.url(forResource: "deadfalld", withExtension: nil) else {
            message = "The helper is missing from the app bundle. Rebuild with scripts/build.sh."
            return
        }
        var args = [Paths.daemonBinary, "--home", Paths.home.path, "--uid", String(getuid()),
                    "--bundle", Bundle.main.bundleIdentifier ?? "local.deadfall.app"]
        for p in placed { args += ["--decoy", p] }
        let plist: [String: Any] = [
            "Label": Paths.daemonLabel, "ProgramArguments": args, "RunAtLoad": true, "KeepAlive": true,
            "ThrottleInterval": 10, "ProcessType": "Interactive", "StandardErrorPath": "/Library/Logs/deadfalld.log",
        ]
        // The plist travels inside the script, never through a file another process could swap
        // while the password dialog is open; base64 keeps it free of shell metacharacters.
        guard let plistData = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
              let requirement = Self.helperRequirement(helper) else {
            message = "Couldn't read the helper's code signature. Rebuild with scripts/build.sh."
            return
        }
        let dir = shellQuote(Paths.systemSupport.path)
        let incidents = shellQuote(Paths.incidents.path)
        let r = await runAsAdmin([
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
        ])
        if !r.ok { message = r.err.contains("-128") ? "Cancelled." : r.err.trimmingCharacters(in: .whitespacesAndNewlines) }
        poll()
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
        settle(i, as: err == ESRCH ? "gone" : (end ? "ended" : "resumed"))
    }

    func settle(_ i: Incident, as how: String) {
        resolutions[i.id] = how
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

func notify(_ title: String, _ body: String) {
    let c = UNMutableNotificationContent()
    c.title = title
    c.body = body
    c.sound = .default
    UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
}
