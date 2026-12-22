import Foundation
import Security

enum Severity: Int, Codable, Comparable, CaseIterable {
    case low, medium, high, critical
    static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    init(daemon: String) {
        self = ["critical": .critical, "high": .high, "medium": .medium][daemon] ?? .low
    }
    var label: String { ["Low", "Medium", "High", "Critical"][rawValue] }
}

struct Finding: Identifiable, Hashable, Codable {
    var id = UUID()
    var path: String
    var name: String
    var engine: String
    var severity: Severity
    var sha256: String?

    var fileName: String { (path as NSString).lastPathComponent }
}

struct ScanStats: Sendable {
    var coverage = ScanCoverage()
    var phase = "Starting"
    var seen = 0          // files walked
    var candidates = 0    // files that can carry code
    var hashed = 0        // new or changed, fingerprinted this scan
    var scanned = 0       // run through the rule sets this scan
    var cloud = 0         // iCloud placeholders, skipped without downloading
    var remembered: Int { max(candidates - hashed, 0) }
}

/// The scan pipeline. Speed comes from never doing the same work twice:
///  1. a raw fts walk per top-level folder, in parallel, reading only metadata;
///  2. a file whose size and modified time match the database is never opened again;
///  3. a hash already cleared by the current rules is never rule-scanned again, wherever it lives;
///  4. rules are precompiled once, so YARA starts in milliseconds instead of a second.
enum Engine {
    static let scriptExts: Set<String> = ["sh", "command", "zsh", "bash", "py", "pl", "rb", "js", "mjs", "cjs", "scpt",
                                          "applescript", "scptd", "jxa", "ps1", "vbs", "bat", "cmd", "php", "hta", "workflow"]
    static let packageExts: Set<String> = ["zip", "dmg", "pkg", "mpkg", "jar", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar",
                                           "iso", "xar", "apk", "ipa"]
    static let binaryExts: Set<String> = ["dylib", "so", "kext", "exe", "dll", "sys", "scr", "com", "msi", "elf", "bin",
                                          "xpc", "node", "docm", "xlsm", "pptm", "doc", "xls", "ppt", "rtf", "pdf", "lnk", "one"]
    // Limit: these are skipped by name anywhere below a place you scan, for speed; a download's own top folder isn't.
    static let skipDirs: Set<String> = [".git", "node_modules", "Caches", "DerivedData", ".Trash", "Containers",
                                        "Group Containers", "CoreSimulator", ".orbstack", ".cargo", ".rustup"]
    /// Your own big libraries, skipped only where macOS keeps them: a folder with the same name anywhere else is checked.
    static let skipPlaces: Set<String> = ["Library/Mail", "Library/Metadata", "Music", "Movies", "Pictures/Photos Library.photoslibrary"]
        .reduce(into: []) { $0.insert(Paths.home.path + "/" + $1) }
    static let maxSize: Int64 = 200_000_000     // fingerprinted up to here
    // Limit: rules skip files over 32 MB (big frameworks, installers); hashes still cover them. Raise if a family needs it.
    static let ruleMaxSize: Int64 = 32_000_000
    static let SF_DATALESS: UInt32 = 0x4000_0000    // iCloud placeholder: reading it would download the file

    enum Kind { case yes, no, magic }

    /// Decides from the name and mode alone. `.magic` means: read four bytes to know.
    static func classify(_ name: String, size: Int64, mode: mode_t, inLaunchFolder: Bool) -> Kind {
        guard size > 0, size <= maxSize else { return .no }
        let ext = (name as NSString).pathExtension.lowercased()
        if ext == "plist" { return inLaunchFolder ? .yes : .no }
        if scriptExts.contains(ext) || packageExts.contains(ext) || binaryExts.contains(ext) { return .yes }
        // Limit: extensionless files are only checked when executable; a non-executable Mach-O can't run by itself.
        if (ext.isEmpty || ext.count > 6), mode & 0o111 != 0 { return .magic }
        return .no
    }

    static func hasExecutableMagic(_ path: String) -> Bool? {
        let fd = open(path, O_RDONLY | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var b = [UInt8](repeating: 0, count: 4)
        let bytes = read(fd, &b, 4)
        guard bytes >= 0 else { return nil }
        guard bytes == 4 else { return false }
        let magic = UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])
        return [0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA, 0x7F454C46].contains(magic)
            || b.starts(with: [0x23, 0x21]) || b.starts(with: [0x4D, 0x5A]) || b.starts(with: [0x50, 0x4B, 0x03, 0x04])
    }

    struct Candidate {
        let path: String, dir: Int, name: String, size: Int64, mtime: Int64
        let sha: Data, rules: Int, clam: Int, changed: Bool
    }

    final class Cancel: @unchecked Sendable {
        private let lock = NSLock()
        private var flag = false
        private var running: Process?
        var isSet: Bool { lock.withLock { flag } }
        func set() { Self.end(lock.withLock { flag = true; return running }) }
        /// The rule scanner running now (nil once it's done), ended by `set`: YARA or ClamAV over a big scan takes minutes.
        func track(_ p: Process?) {
            if lock.withLock({ running = p; return flag }) { Self.end(p) }       // stopped just before it started
        }
        private static func end(_ p: Process?) { if let p, p.isRunning { p.terminate() } }
    }

    /// Shared counters for the parallel walkers.
    final class Tally: @unchecked Sendable {
        private let lock = NSLock()
        private var s = ScanStats(phase: "Looking through files")
        let report: (ScanStats) -> Void
        init(_ report: @escaping (ScanStats) -> Void) { self.report = report }
        func add(seen: Int = 0, candidates: Int = 0, hashed: Int = 0, cloud: Int = 0) {
            let snap: ScanStats? = lock.withLock {
                let before = s.seen
                s.seen += seen; s.candidates += candidates; s.hashed += hashed; s.cloud += cloud
                return s.seen / 1500 != before / 1500 ? s : nil
            }
            if let snap { report(snap) }
        }
        var stats: ScanStats { lock.withLock { s } }
    }

    // MARK: Walk

    struct Walk {
        var candidates: [Candidate] = []
        var findings: [Finding] = []
        var errors = 0, large = 0
    }

    /// Directories waiting to be listed. Every worker pulls from it, so one huge folder spreads over all cores.
    final class DirQueue: @unchecked Sendable {
        private let cond = NSCondition()
        private var dirs: [String] = []
        private var pending = 0                 // queued + being listed
        func push(_ d: String) { cond.withLock { dirs.append(d); pending += 1; cond.signal() } }
        /// nil once every directory has been listed.
        func pop() -> String? {
            cond.withLock {
                while dirs.isEmpty { if pending == 0 { return nil }; cond.wait() }
                return dirs.removeLast()            // depth-first keeps the queue short
            }
        }
        func done() { cond.withLock { pending -= 1; if pending == 0 { cond.broadcast() } } }
    }

    /// One directory's remembered rows, loaded the first time it holds a file worth inspecting.
    struct DirMemory {
        let path: String
        var id = 0
        var rows: [String: Store.FileRow]? = nil
        var unseen: Set<String> = []
        mutating func row(_ name: String) -> Store.FileRow? {
            if rows == nil {
                id = Store.shared.dirID(path)
                rows = Store.shared.files(in: id)
                unseen = Set(rows!.keys)
            }
            unseen.remove(name)
            return rows![name]
        }
    }

    final class Walker: @unchecked Sendable {
        let deepApps: Bool, cancel: Cancel, tally: Tally, queue = DirQueue()
        let ownSupport = Paths.support.path, me = Bundle.main.bundlePath
        private let lock = NSLock()
        private var result = Walk()

        init(deepApps: Bool, cancel: Cancel, tally: Tally) { self.deepApps = deepApps; self.cancel = cancel; self.tally = tally }

        func run(_ roots: [URL]) -> Walk {
            for root in roots {
                let p = Engine.rootPath(root)
                var st = stat()
                guard lstat(p, &st) == 0 else {
                    // A default scan includes optional folders and transient processes.
                    if errno != ENOENT || roots.count == 1 { result.errors += 1 }
                    continue
                }
                var local = Walk()
                if st.st_mode & S_IFMT == S_IFDIR { enter(p, &local, root: true) }
                else if st.st_mode & S_IFMT == S_IFREG {
                    var mem = DirMemory(path: (p as NSString).deletingLastPathComponent)
                    file(p, st, &mem, &local)
                }
                merge(local)
            }
            DispatchQueue.concurrentPerform(iterations: ProcessInfo.processInfo.activeProcessorCount) { _ in
                var local = Walk()
                while let dir = queue.pop() {
                    if !cancel.isSet { visit(dir, &local) }
                    queue.done()
                }
                merge(local)
            }
            return result
        }

        private func merge(_ w: Walk) {
            lock.withLock {
                result.candidates += w.candidates; result.findings += w.findings
                result.errors += w.errors; result.large += w.large
            }
        }

        /// Skips a directory or queues it. An app's signature is checked by whichever worker takes it: checked here, a
        /// folder of apps was verified one app at a time by the one worker listing it.
        private func enter(_ path: String, _ out: inout Walk, root: Bool = false) {
            let name = (path as NSString).lastPathComponent
            if (!root && skipDirs.contains(name)) || skipPlaces.contains(path) || path.hasPrefix(ownSupport) || path == Paths.clamDB || path == me { return }
            queue.push(path)
        }

        /// Checks a queued directory as an app, then lists whatever still needs listing.
        private func visit(_ path: String, _ out: inout Walk) {
            let name = (path as NSString).lastPathComponent
            if name.hasSuffix(".app"), let app = appSignature(path) {
                if app.ours { return }
                let nested = path.dropLast(name.count).contains(".app/")     // helpers inside an app: the outer app is reported
                if nested {
                } else if app.sig == .broken {
                    out.findings.append(Finding(path: path, name: "App signature is broken or modified", engine: "Code signature", severity: .medium))
                } else if !app.sig.trusted && !path.contains("/Xcode/") && !path.contains("/.build/") {
                    out.findings.append(Finding(path: path, name: unsignedApp(app.sig), engine: "Code signature", severity: .low))
                }
                // A valid developer signature seals the bundle: quick scans look only at its main executable.
                if app.sig.trusted && !deepApps {
                    var st = stat()
                    if stat(app.exe, &st) == 0 {
                        var mem = DirMemory(path: (app.exe as NSString).deletingLastPathComponent)
                        file(app.exe, st, &mem, &out)
                    } else { out.errors += 1 }
                    return
                }
            }
            list(path, &out)
        }

        /// Lists one directory (fts reads it with getattrlistbulk): files are handled here, subfolders queued.
        private func list(_ dir: String, _ out: inout Walk) {
            var mem = DirMemory(path: dir)
            var seen = 0, cloud = 0
            let paths: [UnsafeMutablePointer<CChar>?] = [strdup(dir), nil]
            defer { free(paths[0]) }
            guard let fts = paths.withUnsafeBufferPointer({ fts_open($0.baseAddress, FTS_PHYSICAL | FTS_NOCHDIR, nil) }) else { out.errors += 1; return }
            defer { fts_close(fts) }
            var listed = true
            while true {
                errno = 0
                guard let ent = fts_read(fts) else {
                    if errno != 0 { if errno != ENOENT { out.errors += 1 }; listed = false }
                    break
                }
                let e = ent.pointee
                if [FTS_ERR, FTS_DNR, FTS_NS].contains(Int32(e.fts_info)) {
                    if Engine.missed(Int32(e.fts_info), errno: e.fts_errno, owner: e.fts_info == FTS_DNR ? e.fts_statp.pointee.st_uid : getuid()) { out.errors += 1 }
                    listed = false
                    continue
                }
                guard e.fts_level == 1 else { continue }
                let path = String(cString: e.fts_path)
                switch Int32(e.fts_info) {
                case FTS_D:
                    fts_set(fts, ent, FTS_SKIP)
                    enter(path, &out)
                case FTS_F:
                    seen += 1
                    let st = e.fts_statp.pointee
                    if st.st_flags & SF_DATALESS != 0 {     // iCloud placeholder: reading it would download it
                        cloud += 1
                        if mem.rows != nil { mem.unseen.remove((path as NSString).lastPathComponent) }
                    } else {
                        file(path, st, &mem, &out)
                    }
                default: continue
                }
            }
            tally.add(seen: seen, cloud: cloud)
            if listed, let _ = mem.rows, !mem.unseen.isEmpty, !cancel.isSet {
                Store.shared.forget(dir: mem.id, names: Array(mem.unseen))      // deleted since last time
            }
        }

        private func file(_ path: String, _ st: stat, _ mem: inout DirMemory, _ out: inout Walk) {
            let name = (path as NSString).lastPathComponent
            let size = Int64(st.st_size)
            if size > maxSize { out.large += 1; return }
            // A cache key: it wraps, never traps (a file can be dated 1677, which overflows in nanoseconds).
            let mtime = Int64(st.st_mtimespec.tv_sec) &* 1_000_000_000 &+ Int64(st.st_mtimespec.tv_nsec)
            let kind = classify(name, size: size, mode: st.st_mode, inLaunchFolder: mem.path.contains("/Launch"))
            if kind == .no { return }
            let row = mem.row(name)
            if kind == .magic && row == nil {
                guard let executable = hasExecutableMagic(path) else {
                    if Engine.missed(FTS_ERR, errno: errno, owner: st.st_uid) { out.errors += 1 }
                    return
                }
                if !executable { return }
            }
            if let row, row.size == size, row.mtime == mtime, let sha = row.sha {
                out.candidates.append(Candidate(path: path, dir: mem.id, name: name, size: size, mtime: mtime,
                                                sha: sha, rules: row.rules, clam: row.clam, changed: false))
                tally.add(candidates: 1)
            } else if let sha = digest(path) {
                out.candidates.append(Candidate(path: path, dir: mem.id, name: name, size: size, mtime: mtime,
                                                sha: sha, rules: 0, clam: 0, changed: true))
                tally.add(candidates: 1, hashed: 1)
            } else if Engine.missed(FTS_ERR, errno: errno, owner: st.st_uid) { out.errors += 1 }
        }
    }

    /// Whether an entry the scan couldn't read is a gap in it. Not one gone since it was queued (a build's or a browser's
    /// temporary folder), nor a folder or file only root or another account may open (SIP's and macOS's own under /Library,
    /// a root-only installer package): no access setting opens those. One of yours that macOS keeps from Deadfall is one:
    /// Full Disk Access opens it. A file fts couldn't stat has no owner to go by.
    static func missed(_ info: Int32, errno err: Int32, owner: uid_t) -> Bool {
        if err == ENOENT || err == ENOTDIR { return false }
        return !((info == FTS_DNR || info == FTS_ERR) && (err == EACCES || err == EPERM) && owner != getuid())
    }

    /// Where a scan root really is: /tmp, /etc and /var are links to /private, and a root that is a link was skipped.
    /// Links inside the walk are still never followed.
    static func rootPath(_ root: URL) -> String {
        guard let r = realpath(root.path, nil) else { return root.standardizedFileURL.path }
        defer { free(r) }
        return String(cString: r)
    }

    /// Signature verdict for an app bundle, cached by its executable's size and modified time.
    static func appSignature(_ path: String) -> (sig: Signature, exe: String, ours: Bool)? {
        guard let info = NSDictionary(contentsOfFile: path + "/Contents/Info.plist"),
              let exeName = info["CFBundleExecutable"] as? String else { return nil }
        let exe = path + "/Contents/MacOS/" + exeName
        if info["CFBundleIdentifier"] as? String == "local.deadfall.app", isDeadfall(path) { return (.developer(""), exe, true) }
        var st = stat(), seal = stat(), top = stat()
        guard stat(exe, &st) == 0 else { return nil }
        // The executable, the seal over the rest of the bundle, and its top folder: replacing any, or adding or removing
        // something at the top, reads the signature again.
        // Limit: a file inside Contents changed in place, the seal left as it was, keeps the cached verdict until the
        // executable changes; checking the whole bundle every scan is what the cache saves.
        _ = stat(path + "/Contents/_CodeSignature/CodeResources", &seal)
        _ = stat(path + "/Contents", &top)
        let stamp = Int64(st.st_mtimespec.tv_sec) &* 1_000_003 &+ Int64(st.st_size) &+ Int64(bitPattern: st.st_ino) &* 31
            &+ Int64(seal.st_mtimespec.tv_sec) &* 7_919 &+ Int64(top.st_mtimespec.tv_sec) &* 104_729
        let codes: [Signature] = [.apple, .developer(""), .adhoc, .unsigned, .broken, .selfSigned]     // stored by index: append only
        if let i = Store.shared.appVerdict(path, stamp: stamp), codes.indices.contains(i) { return (codes[i], exe, false) }
        let sig = signature(of: URL(fileURLWithPath: path))
        let i: Int = switch sig { case .apple: 0; case .developer: 1; case .adhoc: 2; case .unsigned: 3; case .broken: 4; case .selfSigned: 5 }
        Store.shared.saveApp(path, stamp: stamp, sig: i)
        return (sig, exe, false)
    }

    /// What a scan calls an app no registered developer signed. A self-signed one names a signer anyone can make up,
    /// as apps re-signed by download sites do: told apart from an unsigned build, still Low (open-source apps do it too).
    static func unsignedApp(_ sig: Signature) -> String {
        sig == .selfSigned ? "App is self-signed, not by a registered developer" : "App has no developer signature"
    }

    /// Deadfall's own designated requirement, worked out once.
    nonisolated(unsafe) static let ownRequirement: SecRequirement? = {
        var me: SecCode?, mine: SecStaticCode?, req: SecRequirement?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me, SecCodeCopyStaticCode(me, [], &mine) == errSecSuccess, let mine,
              SecCodeCopyDesignatedRequirement(mine, [], &req) == errSecSuccess else { return nil }
        return req
    }()

    /// This process's own signing information, read once. Protection's init reads it, and ownRequirement, at launch: once
    /// Turn on or an installer has swapped the app, this process runs a deleted file and macOS can't read them any more.
    nonisolated(unsafe) static let ownInfo: [String: Any]? = {
        var me: SecCode?, mine: SecStaticCode?, info: CFDictionary?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me, SecCodeCopyStaticCode(me, [], &mine) == errSecSuccess, let mine,
              SecCodeCopySigningInformation(mine, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return info as? [String: Any]
    }()

    /// Any version of Deadfall from the same developer: a build signed with a Developer ID team accepts other builds from
    /// that team, which no one else can sign. An ad-hoc build has no team, so only that very build counts.
    nonisolated(unsafe) static let ownTeam = (ownInfo?[kSecCodeInfoTeamIdentifier as String] as? String).flatMap(teamRequirement)

    /// Every earlier release, by the code directory hash it was published with (its Deadfall-<v>.cdhash). An ad-hoc build
    /// accepts only itself, so a scan read an older release left in Downloads as a stealer: its rules and its fire drill
    /// hold what the rules look for. The release workflow fails until the latest release is listed here.
    /// ponytail: a release newer than the running one isn't known; a Developer ID signature (ownTeam) ends the list.
    static let releases = ["f92d01d912def5bec44d67760a3e9d73a60f301b",      // 0.9.0
                           "e344161ad5e6c1f73e4da197082814249e29efb5"]      // 0.9.1
    nonisolated(unsafe) static let ownReleases: SecRequirement? = {
        var req: SecRequirement?
        let any = releases.map { "cdhash H\"\($0)\"" }.joined(separator: " or ")
        guard SecRequirementCreateWithString(("identifier \"local.deadfall.app\" and (" + any + ")") as CFString, [], &req) == errSecSuccess
        else { return nil }
        return req
    }()

    static func teamRequirement(_ team: String) -> SecRequirement? {
        var req: SecRequirement?
        guard team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }),
              SecRequirementCreateWithString(("identifier \"local.deadfall.app\" and anchor apple generic and certificate leaf[subject.OU] = \"" + team + "\"") as CFString,
                                             [], &req) == errSecSuccess else { return nil }
        return req
    }

    /// Only a real copy of Deadfall skips the scan: any app can claim Deadfall's bundle id, but not its signature.
    static func isDeadfall(_ path: String) -> Bool {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return false }
        // resources too: nothing can hide inside it
        return [ownRequirement, ownTeam, ownReleases].contains { $0.map { SecStaticCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false }
    }

    // MARK: Engines

    static func severity(yaraNamespace ns: String, rule: String) -> (Severity, String) {
        let r = rule.uppercased()
        switch ns {
        case "apple": return (.critical, "Apple XProtect")
        case "deadfall":
            if r.contains("_TEST_") { return (.low, "Deadfall") }
            return (r.contains("_STEALER_") ? .high : .medium, "Deadfall behavior rules")
        case "custom": return (.high, "Your rules")
        default:
            if r.contains("_APT_") { return (.critical, "YARA-Forge") }
            if ["HKTL", "HACKTOOL", "VULN", "_TOOL_", "PENTEST"].contains(where: r.contains) { return (.low, "YARA-Forge") }
            if ["SUSP", "_PUA", "_PUP", "GEN_"].contains(where: r.contains) { return (.medium, "YARA-Forge") }
            return (.high, "YARA-Forge")
        }
    }

    private static func listFile(_ paths: [String]) -> URL {
        let list = FileManager.default.temporaryDirectory.appending(path: "deadfall-\(UUID().uuidString).txt")
        try? paths.filter { !$0.contains("\n") }.joined(separator: "\n").write(to: list, atomically: true, encoding: .utf8)
        return list
    }

    /// What a rule scan found, and the files it didn't read, which mustn't be marked as checked.
    struct RuleScan { var found: [Finding] = []; var unread: Set<String> = [] }

    /// No -a: with a scan list, YARA's timeout is one deadline for the whole list, not one per file. Past it YARA stops
    /// reading the list, sometimes still exiting 0, so a long scan lost every result or passed files it never read.
    /// A scan that runs too long is stopped with Cancel.
    static let yaraFlags = ["-f", "-w", "-N", "-e", "--scan-list"]

    static func yaraScan(_ paths: [String], rules: ThreatDB.Compiled, cancel: Cancel) -> RuleScan {
        guard !paths.isEmpty else { return RuleScan() }
        let list = listFile(paths)
        defer { try? FileManager.default.removeItem(at: list) }
        let threads = String(ProcessInfo.processInfo.activeProcessorCount)
        let r = sh(Paths.yara, ["-p", threads] + yaraFlags + rules.args + [list.path], started: cancel.track)
        cancel.track(nil)
        return ruleScan(r, paths: paths, stopped: cancel.isSet)
    }

    /// YARA's answer. Stopped or failed: every file is read again next time, but a hit it printed in full is still a hit;
    /// a last line without its newline was cut off mid-write.
    static func ruleScan(_ r: ShellResult, paths: [String], stopped: Bool) -> RuleScan {
        let failed = stopped || r.status != 0
        // YARA goes on past a file it can't open, and says so: "error scanning <path>: could not open file".
        let unread = Set(r.err.split(separator: "\n").compactMap { l -> String? in
            guard l.hasPrefix("error scanning "), let colon = l.range(of: ": ", options: .backwards) else { return nil }
            return String(l[l.index(l.startIndex, offsetBy: 15)..<colon.lowerBound])
        })
        var out: [Finding] = []
        var lines = r.out.split(separator: "\n")
        if failed && !r.out.hasSuffix("\n") { lines = lines.dropLast() }
        for line in lines {
            guard let space = line.firstIndex(of: " ") else { continue }
            let id = line[..<space], path = String(line[line.index(after: space)...])
            let parts = id.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let (sev, engine) = severity(yaraNamespace: String(parts[0]), rule: String(parts[1]))
            out.append(Finding(path: path, name: readable(String(parts[1])), engine: engine, severity: sev))
        }
        return RuleScan(found: out, unread: failed ? Set(paths) : unread)
    }

    static func clamScan(_ paths: [String], cancel: Cancel) -> RuleScan {
        guard !paths.isEmpty, FileManager.default.isExecutableFile(atPath: Paths.clamscan) else { return RuleScan(unread: Set(paths)) }
        let list = listFile(paths)
        defer { try? FileManager.default.removeItem(at: list) }
        let r = sh(Paths.clamscan, ["--no-summary", "-i", "--file-list=\(list.path)", "--max-filesize=200M", "--max-scansize=400M"], started: cancel.track)
        cancel.track(nil)
        // Stopped: its output may end mid-line, and the next scan checks these files again. 0: clean, 1: found, 2: an error.
        if cancel.isSet || ![0, 1, 2].contains(r.status) { return RuleScan(unread: Set(paths)) }
        // "WARNING: <path>: Can't access file", or "<path>: <why> ERROR". An error it doesn't name leaves them all unread.
        var unread = Set((r.out + "\n" + r.err).split(separator: "\n").compactMap { l -> String? in
            let s = l.hasPrefix("WARNING: ") && l.hasSuffix(": Can't access file") ? l.dropFirst(9).dropLast(19)
                : l.hasSuffix(" ERROR") ? l.range(of: ": ", options: .backwards).map { l[..<$0.lowerBound] } ?? "" : ""
            return s.isEmpty ? nil : String(s)
        })
        if r.status == 2 && unread.isDisjoint(with: paths) { unread = Set(paths) }
        let found: [Finding] = r.out.split(separator: "\n").compactMap { line in
            guard line.hasSuffix(" FOUND"), let colon = line.range(of: ": ", options: .backwards) else { return nil }
            let sig = String(line[colon.upperBound...].dropLast(6))
            let sev: Severity = sig.hasPrefix("PUA.") || sig.contains("Eicar") ? .low : sig.hasPrefix("Heuristics.") ? .medium : .high
            return Finding(path: String(line[..<colon.lowerBound]), name: sig, engine: "ClamAV", severity: sev)
        }
        return RuleScan(found: found, unread: unread)
    }

    /// "SIGNATURE_BASE_MAL_Stealer_Foo_Jan25" -> "MAL Stealer Foo Jan25"
    static func readable(_ rule: String) -> String {
        var r = rule
        for prefix in ["SIGNATURE_BASE_", "ELASTIC_", "DEADFALL_", "Deadfall_", "XProtect_", "XPROTECT_"] where r.hasPrefix(prefix) {
            r.removeFirst(prefix.count)
        }
        return r.replacingOccurrences(of: "_", with: " ")
    }

    /// The ClamAV database version, so files cleared by an older ClamAV get one more look.
    static var clamVersion: Int { Int(Store.shared.meta("clam.version")?.filter(\.isNumber) ?? "") ?? 1 }

    // MARK: Pipeline

    /// `watched`: the self-test's own guarded places, instead of the installed helper's.
    static func scan(_ roots: [URL], deepApps: Bool, clamAV: Bool, cancel: Cancel, watched: [String]? = nil,
                     progress: @escaping (ScanStats) -> Void) async -> (findings: [Finding], stats: ScanStats) {
        let tally = Tally(progress)
        let walked = Walker(deepApps: deepApps, cancel: cancel, tally: tally).run(roots)
        var findings = walked.findings
        var stats = tally.stats
        let candidates = walked.candidates
        if cancel.isSet { return (findings, stats) }

        // Rules: one representative path per unseen hash. Duplicates share the verdict.
        let compiled = ThreatDB.compiledRules()
        let version = compiled?.version ?? 0
        let cleared = version == 0 ? [] : Store.shared.clearedHashes(rules: version)
        var bySha: [Data: [Candidate]] = [:]
        for c in candidates where version != 0 && c.rules != version && c.size <= ruleMaxSize && !cleared.contains(c.sha) {
            bySha[c.sha, default: []].append(c)
        }
        let clamVer = clamVersion
        var byShaClam: [Data: [Candidate]] = [:]
        if clamAV { for c in candidates where c.clam != clamVer { byShaClam[c.sha, default: []].append(c) } }

        stats.coverage.accessErrors = walked.errors
        stats.coverage.large = walked.large
        stats.coverage.cloud = stats.cloud
        stats.coverage.hashOnly = candidates.lazy.filter { $0.size > ruleMaxSize }.count
        stats.coverage.unavailableYARA = version == 0
        stats.coverage.unavailableClam = clamAV && !FileManager.default.isExecutableFile(atPath: Paths.clamscan)
        stats.phase = bySha.isEmpty ? "Checking fingerprints" : "Matching \(bySha.count.grouped) files against every rule set"
        progress(stats)
        // Each group's scan goes to a path the scan list can hold: one without a newline. A group with none isn't scanned,
        // and isn't marked checked either.
        // Nor one in a place the helper guards: YARA or ClamAV opening it would be frozen, and the scan with it. Deadfall
        // hashed it itself, and a copy anywhere else still goes to them.
        let watched = watched ?? Tripwire.watched(NSDictionary(contentsOfFile: Paths.daemonPlist)?["ProgramArguments"] as? [String] ?? [])
        func guarded(_ path: String) -> Bool { watched.contains { $0.hasSuffix("/") ? path.utf8.starts(with: $0.utf8) : path == $0 } }
        let ruleRep = bySha.compactMapValues { g in g.first { !$0.path.contains("\n") && !guarded($0.path) }?.path }
        let clamRep = byShaClam.compactMapValues { g in g.first { !$0.path.contains("\n") && !guarded($0.path) }?.path }
        let ruleKept = bySha.filter { ruleRep[$0.key] == nil && $0.value.contains { guarded($0.path) } }.keys
        let clamKept = byShaClam.filter { clamRep[$0.key] == nil && $0.value.contains { guarded($0.path) } }.keys
        let kept = Set(ruleKept).union(clamKept).count
        stats.coverage.guarded = kept > 0 ? kept : nil
        var hits: [Finding] = [], ruleUnread = Set<String>(), clamUnread = Set<String>()
        if let compiled {
            let r = yaraScan(Array(ruleRep.values), rules: compiled, cancel: cancel)
            hits += r.found; ruleUnread = r.unread
        }
        if !clamRep.isEmpty && !cancel.isSet {
            stats.phase = "Running ClamAV"
            progress(stats)
            let r = clamScan(Array(clamRep.values), cancel: cancel)
            hits += r.found; clamUnread = r.unread
        }
        // Only count successful representative reads. An unrepresentable name is a missed check too.
        stats.scanned = ruleRep.values.lazy.filter { !ruleUnread.contains($0) }.count
        stats.coverage.missedYARA = bySha.count - ruleKept.count - stats.scanned
        stats.coverage.missedClam = byShaClam.count - clamKept.count - clamRep.values.lazy.filter { !clamUnread.contains($0) }.count
        // Copy each verdict to every file with the same bytes.
        let shaOf = Dictionary(candidates.map { ($0.path, $0.sha) }, uniquingKeysWith: { a, _ in a })
        let twins = Dictionary(grouping: candidates, by: \.sha)
        for f in hits {
            guard let sha = shaOf[f.path] else { findings.append(f); continue }
            for c in twins[sha] ?? [] {
                var copy = f; copy.id = UUID(); copy.path = c.path; copy.sha256 = sha.hex
                findings.append(copy)
            }
        }

        // Remember: every file now has a hash on record; clean ones are marked cleared at these versions.
        let flagged = Set(hits.compactMap { shaOf[$0.path] })
        let finished = !cancel.isSet
        var rows: [(dir: Int, name: String, size: Int64, mtime: Int64, sha: Data, rules: Int, clam: Int)] = []
        for c in candidates {
            let bad = flagged.contains(c.sha)
            let ruled = ruleRep[c.sha].map { !ruleUnread.contains($0) } == true || cleared.contains(c.sha) || c.size > ruleMaxSize
            let rules = bad ? 0 : (finished && version != 0 && ruled ? version : c.rules)
            let clam = bad ? 0 : (finished && clamRep[c.sha].map { !clamUnread.contains($0) } == true ? clamVer : c.clam)
            if c.changed || rules != c.rules || clam != c.clam {
                rows.append((c.dir, c.name, c.size, c.mtime, c.sha, rules, clam))
            }
        }
        Store.shared.remember(rows)
        Store.shared.compact()

        // Hash intel: one join over everything Deadfall has ever seen, limited to what this scan covered.
        let scope = roots.map(Engine.rootPath)
        let ignored = Store.shared.ignoredHashes()
        for hit in Store.shared.retroHunt() where !ignored.contains(hit.sha) {
            guard scope.contains(where: { hit.path == $0 || hit.path.hasPrefix($0 == "/" ? "/" : $0 + "/") }),
                  FileManager.default.fileExists(atPath: hit.path) else { continue }
            findings.append(Finding(path: hit.path, name: hit.name, engine: hit.source == "You" ? "Your hashes" : hit.source,
                                    severity: .critical, sha256: hit.sha.hex))
        }

        // Drop what the user chose to ignore, keep the worst finding per file and engine.
        var best: [String: Finding] = [:]
        for var f in findings {
            if f.sha256 == nil { f.sha256 = shaOf[f.path]?.hex }
            if let h = f.sha256.flatMap(Data.init(hex:)), ignored.contains(h) { continue }
            let key = f.path + "|" + f.engine
            if best[key].map({ $0.severity < f.severity }) ?? true { best[key] = f }
        }
        stats.phase = "Done"
        return (best.values.sorted { ($0.severity, $1.path) > ($1.severity, $0.path) }, stats)
    }
}
