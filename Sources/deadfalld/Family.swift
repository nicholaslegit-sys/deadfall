// The rest of a caught program's family, and what it was about to send.
//
// eslogger can't stop anything before it happens, so a catch freezes the program a moment after it touched the bait.
// Freezing its process group misses what it started in a session of its own (setsid, `nohup … &`) and what a double
// fork handed to launchd, and either could still upload what it took. So everything it started is frozen with it,
// and on a theft, files it made in a temporary folder and only it has open are locked to root until you decide.

import Foundation
import Darwin

/// eslogger's start_time, "2026-12-10T09:14:02.123456Z", in microseconds since 1970: the kernel's own precision, so a
/// process's start reads the same from an event and from proc_pidinfo. Read by hand: it runs several times for nearly every
/// event, ISO8601DateFormatter there left the helper 40 seconds behind after the Mac started, and timegm, which checks the
/// time zone on every call, was a third of the event loop's time on forks and execs.
func startTime(_ v: Any?) -> Int64? {
    guard var s = v as? String else { return nil }
    return s.withUTF8 { b -> Int64? in
        func num(_ i: Int, _ n: Int) -> Int? {
            var x = 0
            for c in b[i..<i + n] { guard c >= 48, c <= 57 else { return nil }; x = x * 10 + Int(c - 48) }
            return x
        }
        guard b.count >= 20, b[4] == 45, b[7] == 45, b[10] == 84, b[13] == 58, b[16] == 58, let y = num(0, 4), let mo = num(5, 2), let d = num(8, 2),
              let h = num(11, 2), let mi = num(14, 2), let sec = num(17, 2), (1...12).contains(mo), (1...31).contains(d), h < 24, mi < 60, sec <= 60 else { return nil }
        // Days since 1970 from a civil date (Howard Hinnant's days_from_civil).
        let yy = mo <= 2 ? y - 1 : y, era = yy / 400, yoe = yy - era * 400
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5 + d - 1
        var us = 0, k = 20
        while k < b.count, k < 26, b[k] >= 48, b[k] <= 57 { us = us * 10 + Int(b[k] - 48); k += 1 }
        for _ in k..<26 { us *= 10 }
        return Int64((era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + sec) * 1_000_000 + Int64(us)
    }
}

/// Who started whom, from eslogger's fork and exec events (a posix_spawn may show up only as an exec). Each link names
/// the parent by pid and start time, so a pid handed out again later never stands in for the one recorded.
// Limit: every fork line is decoded in full, like exec's. A program forking nonstop costs the helper about what it
// costs itself; pulling the few fields out of the raw line would make that cheaper.
struct Lineage {
    struct Link: Equatable { let parent: Int32; let parentStart: Int64; let start: Int64 }
    var forkedBy: [Int32: Link] = [:]           // the process it was forked or spawned from, kept after launchd adopts it
    var answersTo: [Int32: Link] = [:]          // the process macOS holds responsible for it, such as the app behind a helper
    var born: [Int32: Int64] = [:]              // when the latest process seen with each pid started
    var security: [Int32: (start: Int64, args: [String])] = [:]   // what each run of Apple's security tool was started to do
    // All are keyed by pid, so they never hold more entries than macOS has pids.

    /// Records the process a fork or exec event is about, and returns its pid.
    @discardableResult
    mutating func note(_ msg: [String: Any]) -> Int32? {
        guard let event = msg["event"] as? NSDictionary else { return nil }
        let child = (event["fork"] as? NSDictionary)?["child"] as? NSDictionary
        guard let d = child ?? (event["exec"] as? NSDictionary)?["target"] as? NSDictionary else { return nil }
        let p = Proc(d), forker = child == nil ? Proc(nil) : Proc(msg["process"])
        guard p.pid > 1, let start = p.start else { return nil }
        if forker.pid > 1, let s = forker.start { born[forker.pid] = s }
        born[p.pid] = start
        // Its open of your keychain doesn't say which command it runs; its exec's arguments, which it can't rewrite, do.
        // Not a run over 4 KB or 32 words: securityShows then says no, and a flood of long ones can't hold memory for two
        // hours. Words counted too: 100,000 empty ones add up to no bytes.
        if child == nil {
            let args = p.platform && p.signingID == "com.apple.security" ? (event["exec"] as? NSDictionary)?["args"] as? [String] ?? [] : []
            security[p.pid] = !args.isEmpty && args.count <= 32 && args.reduce(0, { $0 + $1.utf8.count }) <= 4096 ? (start, args) : nil
        }
        // A parent's start: exact from the process that forked, otherwise the kernel's or the last one seen with that
        // pid, as long as it started first. One that started later got the pid after the parent was gone.
        func startOf(_ pid: Int32) -> Int64? { [kinAt(pid)?.start, born[pid]].compactMap { $0 }.first { $0 <= start } }
        let parent = (d["original_ppid"] as? Int).map(Int32.init(truncatingIfNeeded:)) ?? p.ppid
        if parent > 1, child != nil || forkedBy[p.pid]?.start != start, let s = startOf(parent) {
            forkedBy[p.pid] = Link(parent: parent, parentStart: s, start: start)
        }
        if p.responsible > 1, p.responsible != p.pid, let s = startOf(p.responsible) {
            answersTo[p.pid] = Link(parent: p.responsible, parentStart: s, start: start)
        }
        return p.pid
    }

    // Limit: two hours of history, so a double fork older than that isn't traced back. Keep more if that matters.
    mutating func prune(now: Double) {
        let cut = Int64((now - 7200) * 1_000_000)
        forkedBy = forkedBy.filter { $0.value.start >= cut }
        answersTo = answersTo.filter { $0.value.start >= cut }
        born = born.filter { $0.value >= cut }
        security = security.filter { $0.value.start >= cut }
    }
}

var lineage = Lineage()

/// A process as the family search sees it, read from the kernel.
struct Kin: Equatable {
    var pid: Int32
    var ppid: Int32 = 0
    var group: Int32 = 0
    var start: Int64
    var uid: uid_t = 0
    var exe = ""

    var record: [String: Any] { ["pid": Int(pid), "group": Int(group), "start": Int(start), "exe": exe] }
    init(pid: Int32, ppid: Int32 = 0, group: Int32 = 0, start: Int64, uid: uid_t = 0, exe: String = "") {
        self.pid = pid; self.ppid = ppid; self.group = group; self.start = start; self.uid = uid; self.exe = exe
    }
    init?(_ d: [String: Any]) {
        guard let pid = d["pid"] as? Int, let start = d["start"] as? Int else { return nil }
        self.init(pid: Int32(truncatingIfNeeded: pid), group: Int32(truncatingIfNeeded: d["group"] as? Int ?? 0), start: Int64(start), exe: d["exe"] as? String ?? "")
    }
}

func kinAt(_ pid: Int32) -> Kin? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard pid > 1, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
    return Kin(pid: pid, ppid: Int32(bitPattern: info.pbi_ppid), group: Int32(bitPattern: info.pbi_pgid),
               start: Int64(info.pbi_start_tvsec) * 1_000_000 + Int64(info.pbi_start_tvusec), uid: info.pbi_uid)
}

func liveProcesses() -> [Kin] {
    var list = [Int32](repeating: 0, count: 8192)
    let n = proc_listallpids(&list, Int32(list.count * MemoryLayout<Int32>.size))
    return list.prefix(Int(max(n, 0))).compactMap(kinAt)
}

/// Whether it's still the very process recorded, not another given the same number since.
func same(_ k: Kin) -> Bool { kinAt(k.pid)?.start == k.start }

/// The processes in `live` that `roots` started: through their live parent, through programs that have since exited
/// (a double fork hands its child to launchd), or as helpers macOS holds them responsible for. However many generations:
/// the walk up is a loop over what it has seen, never recursion an attacker could make deep.
func family(of roots: [Kin], live: [Kin], lineage: Lineage) -> [Kin] {
    struct Node: Hashable { let pid: Int32; let start: Int64 }
    let rootSet = Set(roots.map { Node(pid: $0.pid, start: $0.start) })
    let alive = Dictionary(live.map { ($0.pid, $0) }, uniquingKeysWith: { a, _ in a })
    var misses = Set<Node>()                                        // every trail up from these misses the roots
    func parents(_ n: Node) -> [Node] {
        var up: [Node] = []
        if let k = alive[n.pid], k.start == n.start, k.ppid > 1, let p = alive[k.ppid], p.start <= n.start { up.append(Node(pid: p.pid, start: p.start)) }
        for l in [lineage.forkedBy[n.pid], lineage.answersTo[n.pid]] {
            if let l, l.start == n.start, l.parentStart <= n.start { up.append(Node(pid: l.parent, start: l.parentStart)) }
        }
        return up
    }
    func leads(_ from: Node) -> Bool {
        var seen: Set<Node> = [from], todo = [from]
        while let n = todo.popLast() {
            if rootSet.contains(n) { return true }
            for p in parents(n) where !misses.contains(p) && seen.insert(p).inserted { todo.append(p) }
        }
        misses.formUnion(seen)
        return false
    }
    return live.filter { k in let n = Node(pid: k.pid, start: k.start); return !rootSet.contains(n) && leads(n) }
}

/// What a family freeze leaves running: what freeze() never stops, and this helper's own pieces. Never because its path
/// is gone: a program that deleted its own file has none.
func spared(_ k: Kin) -> Bool {
    if k.pid == getpid() || k.pid == esPID { return true }
    let name = (k.exe as NSString).lastPathComponent
    return isProtected(appleProtected.contains(name) || terminals.contains(name) ? procAt(k.pid) : Proc(pid: k.pid, exe: k.exe))
}

func stop(_ k: inout Kin) -> Bool {
    k.exe = execPath(k.pid)
    return !spared(k) && kill(k.pid, SIGSTOP) == 0
}

/// Freezes the rest of the family of `roots`, what freeze() just stopped. Returns the members it froze.
func freezeFamily(_ roots: [Kin]) -> [Kin] {
    var frozen: [Kin] = [], tried = Set<Int32>()
    for _ in 0..<3 {                                                // again, for anything started while a round ran
        let found = family(of: roots + frozen, live: liveProcesses(), lineage: lineage).filter { !tried.contains($0.pid) }
        guard !found.isEmpty else { break }
        for var k in found {
            tried.insert(k.pid)
            if stop(&k) { frozen.append(k) }
        }
    }
    return frozen
}

// MARK: - Catches with a family, shared with the auto-end timer's thread

let kinLock = NSLock()
/// Frozen members, and locked files, by the id of the catch they belong to (its process group, or its pid).
var families: [Int32: [Kin]] = [:]
var heldFor: [Int32: [Held]] = [:]
/// Catches still being read past: what they started just before the freeze shows up in the events after it.
/// `outcome` is 0 while frozen, then SIGCONT or SIGKILL once decided, so a late member follows the decision.
struct Watch { let id: Int32; let roots: [Kin]; let until: Double; var outcome: Int32 = 0 }
var watching: [Watch] = []

func remember(_ id: Int32, roots: [Kin], kin: [Kin], held: [Held]) {
    kinLock.withLock {
        if !kin.isEmpty { families[id, default: []] += kin }
        if !held.isEmpty { heldFor[id, default: []] += held }
        watching.append(Watch(id: id, roots: roots, until: Date().timeIntervalSince1970 + 5))
    }
}

/// A fork or exec read soon after a catch: if a caught program started it in the moment before its freeze, it gets what
/// the catch got. Frozen with it; ended, if you already ended the catch; left alone, if you let it go.
func adopt(_ pid: Int32, now: Double) {
    let open = kinLock.withLock {
        watching.removeAll { $0.until < now }
        return watching.map { ($0, families[$0.id] ?? []) }
    }
    guard !open.isEmpty, var k = kinAt(pid) else { return }
    let live = [k] + [kinAt(k.ppid)].compactMap { $0 }
    for (w, kin) in open where family(of: w.roots + kin, live: live, lineage: lineage).contains(where: { $0.pid == pid }) {
        switch w.outcome {
        case SIGCONT: break
        case SIGKILL: k.exe = execPath(pid); if !spared(k) { kill(pid, SIGKILL) }
        default: if stop(&k) { kinLock.withLock { families[w.id, default: []].append(k) } }
        }
        return
    }
}

/// You decided about a catch, or something ended it: its family follows. On SIGCONT what was locked is given back first,
/// before anything in the family runs again, then they continue; on SIGKILL they end, and what was locked stays locked:
/// it was packed to leave the Mac. Never touches frozenGroups, so the auto-end timer's thread may call it.
func settle(_ id: Int32, _ sig: Int32) {
    let (kin, held) = kinLock.withLock {
        for i in watching.indices where watching[i].id == id { watching[i].outcome = sig }
        return (families.removeValue(forKey: id) ?? [], heldFor.removeValue(forKey: id) ?? [])
    }
    let stuck = sig == SIGCONT ? held.filter { !unlock($0) } : []
    for k in kin where same(k) { kill(k.pid, sig) }
    if !stuck.isEmpty {
        recordAlert("Some files stayed locked", "Deadfall couldn't give back \(stuck.map(\.path).joined(separator: ", ")): each changed after it was locked. Only an administrator can open them now.")
    }
}

/// Whether a catch still has its family or locked files, which deciding about it settles.
func undecided(_ id: Int32) -> Bool { kinLock.withLock { families[id] != nil || heldFor[id] != nil } }

/// The catch a signal's target belongs to, if it has a family or locked files.
func catchOf(_ t: Proc) -> Int32? {
    kinLock.withLock { [t.group, t.pid].first { $0 > 1 && (families[$0] != nil || heldFor[$0] != nil) } }
}

/// Whether a process is a frozen member of a catch's family, so letting it go behind your back is caught like the rest.
func frozenMember(_ t: Proc) -> Bool {
    kinLock.withLock { families.values.contains { $0.contains { $0.pid == t.pid && (t.start ?? $0.start) == $0.start } } }
}

/// After a restart, a catch still frozen gets its family and locked files back, so deciding about it still reaches them.
// Limit: a catch you decided about while the helper was restarting leaves its family frozen and its files locked.
func restoreFamily(_ d: [String: Any], _ id: Int32) {
    let kin = (d["family"] as? [[String: Any]] ?? []).compactMap(Kin.init).filter { same($0) && stillFrozen($0.pid) }
    let held = (d["held"] as? [[String: Any]] ?? []).compactMap(Held.init)
    kinLock.withLock {
        if !kin.isEmpty { families[id] = kin }
        if !held.isEmpty { heldFor[id] = held }
    }
}

// MARK: - Locking what it made

/// The rules that mean something was taken: what it made next is likely what it was about to send.
let lockRules: Set<String> = ["decoy", "guarded-file", "browser-credentials", "notes-grab", "browser-key", "archive-upload"]

/// Where stealers pack what they take: the shared and per-user temporary folders, on this Mac's own disk. Never your
/// documents or an app's own data, so a program caught by mistake can't be left unable to open its files.
let stagingFolders = ["/private/tmp/", "/private/var/tmp/", "/private/var/folders/"]
let dataVolume: Int32 = { var st = stat(); return stat("/private/var/folders", &st) == 0 ? st.st_dev : -1 }()

/// A file a caught family made, made root's until you decide, with what's needed to give it back.
struct Held: Equatable {
    let path: String
    let uid: uid_t, gid: gid_t, mode: mode_t, flags: UInt32
    let dev: Int32, ino: UInt64

    var record: [String: Any] { ["path": path, "uid": Int(uid), "gid": Int(gid), "mode": Int(mode), "flags": Int(flags), "dev": Int(dev), "ino": Int(ino)] }
    init(path: String, uid: uid_t, gid: gid_t, mode: mode_t, flags: UInt32, dev: Int32, ino: UInt64) {
        self.path = path; self.uid = uid; self.gid = gid; self.mode = mode; self.flags = flags; self.dev = dev; self.ino = ino
    }
    /// nil for a number that doesn't fit, rather than a crash at every start.
    init?(_ d: [String: Any]) {
        guard let path = d["path"] as? String, let uid = (d["uid"] as? Int).flatMap(uid_t.init(exactly:)),
              let gid = (d["gid"] as? Int).flatMap(gid_t.init(exactly:)), let mode = (d["mode"] as? Int).flatMap(mode_t.init(exactly:)),
              let flags = UInt32(exactly: d["flags"] as? Int ?? 0), let dev = d["dev"] as? Int,
              let ino = (d["ino"] as? Int).flatMap(UInt64.init(exactly:)) else { return nil }
        self.init(path: path, uid: uid, gid: gid, mode: mode, flags: flags, dev: Int32(truncatingIfNeeded: dev), ino: ino)
    }
}

/// Paths of the files a process has open.
func openFiles(_ pid: Int32) -> [String] {
    let stride = MemoryLayout<proc_fdinfo>.stride
    let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
    guard size > 0 else { return [] }
    var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / stride + 16)
    let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * stride))
    guard got > 0 else { return [] }
    return fds.prefix(Int(got) / stride).compactMap { fd in
        guard fd.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) else { return nil }
        var info = vnode_fdinfowithpath()
        let want = Int32(MemoryLayout<vnode_fdinfowithpath>.size)
        guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &info, want) == want else { return nil }
        let path = withUnsafeBytes(of: info.pvip.vip_path) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
        return path.hasPrefix("/") ? path : nil
    }
}

/// Opens a file without following a symlink anywhere along its path, so a folder swapped for a link mid-way can't
/// point the lock at another file.
func openExactly(_ path: String) -> Int32 {
    let parts = path.split(separator: "/").map(String.init)
    guard path.hasPrefix("/"), !parts.isEmpty, !parts.contains(".."), !parts.contains(".") else { return -1 }
    var dir = open("/", O_RDONLY | O_DIRECTORY)
    for p in parts.dropLast() {
        let next = dir < 0 ? -1 : openat(dir, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        if dir >= 0 { close(dir) }
        dir = next
    }
    guard dir >= 0 else { return -1 }
    defer { close(dir) }
    return openat(dir, parts.last!, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)
}

/// Whether a file is one the family made: a plain file on this Mac's own disk with one name, owned by one of them (never
/// root), born after `since`. Old files it only read, such as your passwords or the decoy, never qualify.
func madeByFamily(_ st: stat, owners: Set<uid_t>, since: Double) -> Bool {
    st.st_mode & S_IFMT == S_IFREG && st.st_nlink == 1 && st.st_uid != 0 && owners.contains(st.st_uid) && st.st_dev == dataVolume
        && Double(st.st_birthtimespec.tv_sec) + Double(st.st_birthtimespec.tv_nsec) / 1e9 >= since - 1
}

func putBack(_ fd: Int32, _ h: Held) -> Bool {
    fchown(fd, h.uid, h.gid) == 0 && fchmod(fd, h.mode) == 0 && fchflags(fd, h.flags) == 0
}

/// Makes a file root's, readable by no one else, and drops any access list or lock flag it had. Works on the opened
/// file, so swapping the path afterwards changes nothing.
// Limit: a program that gives its file a second name first, or maps it into memory and closes it, keeps it.
func lock(_ path: String, owners: Set<uid_t>, since: Double) -> Held? {
    let fd = openExactly(path)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, madeByFamily(st, owners: owners, since: since) else { return nil }
    let h = Held(path: path, uid: st.st_uid, gid: st.st_gid, mode: st.st_mode & 0o7777, flags: st.st_flags, dev: st.st_dev, ino: st.st_ino)
    // Limit: an access list the program put on its own file is dropped, not given back.
    let empty = acl_init(0)
    defer { acl_free(UnsafeMutableRawPointer(empty)) }
    guard fchflags(fd, 0) == 0, fchmod(fd, 0o600) == 0, fchown(fd, 0, 0) == 0, acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) == 0 else {
        _ = putBack(fd, h)
        return nil
    }
    return h
}

/// Gives a locked file back: the very file that was locked, wherever it is now (it may have been renamed), and only
/// while it has one name. Never a file swapped or hard-linked in its place, which would hand someone else's file over.
func unlock(_ h: Held) -> Bool {
    var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN)), fsid = fsid_t(val: (h.dev, 0))
    let now = fsgetpath(&buf, buf.count, &fsid, h.ino) > 0 ? String(cString: buf) : nil
    for path in Set([h.path, now].compactMap { $0 }).sorted() {
        let fd = openExactly(path)
        guard fd >= 0 else { continue }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_dev == h.dev, st.st_ino == h.ino, st.st_nlink == 1 else { continue }
        return putBack(fd, h)
    }
    return false
}

/// Locks what the family made in a temporary folder and still has open, and nothing else has open: a zip being packed,
/// or the one an uploader is about to send. Never the bait, and never what another program also has open.
// Limit: only files open at the catch, made in the ten minutes before it. Ones it wrote and closed earlier are left;
// finding those means decoding every write on the Mac.
func lockStaged(_ members: [Kin], except: @escaping (String) -> Bool) -> [Held] {
    let owners = Set(members.map(\.uid)), since = staging(members)
    // With a time limit: a file on a disk that stopped answering can't hold up the helper.
    guard let paths = bounded(2, gate: stageFree, { staged(members, except: except) }) else { return [] }
    return paths.compactMap { lock($0, owners: owners, since: since) }
}

/// Files made after this count as the family's: since its first member started, and never more than ten minutes back.
func staging(_ members: [Kin]) -> Double {
    max(Double(members.map(\.start).min() ?? .max) / 1_000_000, Date().timeIntervalSince1970 - 600)
}

/// The files lockStaged would lock.
func staged(_ members: [Kin], except: (String) -> Bool) -> [String] {
    guard !members.isEmpty else { return [] }
    let pids = Set(members.map(\.pid)), owners = Set(members.map(\.uid)), since = staging(members)
    // Cheap facts first: asking who else has a file open looks through every process on the Mac. Newest first: a stealer
    // can open filler files before it packs, and what it made last is what it's about to send.
    let fresh = Set(members.flatMap { openFiles($0.pid) }).compactMap { path -> (path: String, born: timespec)? in
        var st = stat()
        guard stagingFolders.contains(where: path.hasPrefix), !except(path), lstat(path, &st) == 0, madeByFamily(st, owners: owners, since: since) else { return nil }
        return (path, st.st_birthtimespec)
    }.sorted { ($0.born.tv_sec, $0.born.tv_nsec, $0.path) > ($1.born.tv_sec, $1.born.tv_nsec, $1.path) }.map(\.path)
    guard !fresh.isEmpty else { return [] }
    // Every other process's open files in one pass: asking about each file in turn went through every process again, and
    // eight files took longer than the two seconds a catch waits, so nothing was locked.
    let others = Set(liveProcesses().filter { !pids.contains($0.pid) }.flatMap { openFiles($0.pid) })
    // Limit: 32 files a catch, so a big app caught by mistake can't hold up the helper. Raise it if a stealer stages more.
    return Array(fresh.lazy.filter { !others.contains($0) }.prefix(32))
}

// MARK: - Self-test, from `deadfalld --selftest`, as you: real processes it starts itself, and files of its own

func familySelftest(_ e: Engine) {
    let t0 = Int64(iso.date(from: "2026-12-10T09:14:02Z")!.timeIntervalSince1970) * 1_000_000
    precondition(startTime("2026-12-10T09:14:02.123456Z") == t0 + 123_456 && startTime("2026-12-10T09:14:02.5Z") == t0 + 500_000
                 && startTime("2026-12-10T09:14:02Z") == t0 && startTime("soon") == nil, "eslogger's start times read to the microsecond")
    for k in stride(from: 0, to: 4_200_000_000, by: 1_234_567) {          // 1970 to 2103, against libc
        var t = tm(), at = time_t(k)
        gmtime_r(&at, &t)
        let s = String(format: "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, k % 1_000_000)
        precondition(startTime(s) == Int64(k) * 1_000_000 + Int64(k % 1_000_000), "start time \(s) reads as libc reads it")
    }

    // Who started whom, from a fork and a spawn: each parent by pid and start. Pids past macOS's highest are never live.
    var l = Lineage()
    func proc(_ pid: Int, _ start: String, parent: Int = 1, responsible: Int = 0) -> [String: Any] {
        ["audit_token": ["pid": pid], "ppid": 1, "original_ppid": parent, "start_time": start,
         "responsible_audit_token": ["pid": responsible == 0 ? pid : responsible], "executable": ["path": "/tmp/x"]]
    }
    let forked: [String: Any] = ["process": proc(200_100, "2026-12-10T09:14:01Z"), "event": ["fork": ["child": proc(200_250, "2026-12-10T09:14:03.5Z", parent: 200_100)]]]
    let spawned: [String: Any] = ["event": ["exec": ["target": proc(200_300, "2026-12-10T09:14:04Z", parent: 200_250, responsible: 200_100)]]]
    precondition(l.note(forked) == 200_250 && l.note(spawned) == 200_300
                 && l.forkedBy[200_250] == .init(parent: 200_100, parentStart: t0 - 1_000_000, start: t0 + 1_500_000)
                 && l.forkedBy[200_300] == .init(parent: 200_250, parentStart: t0 + 1_500_000, start: t0 + 2_000_000)
                 && l.answersTo[200_300]?.parentStart == t0 - 1_000_000 && l.answersTo[200_250] == nil
                 && l.note(["event": ["open": [:]]]) == nil, "forks and spawns record their parent by pid and start, even after launchd adopts the child")
    let late: [String: Any] = ["event": ["exec": ["target": proc(200_400, "2026-12-10T09:14:00Z", parent: 200_300)]]]
    precondition(l.note(late) == 200_400 && l.forkedBy[200_400] == nil, "a parent that started after its child is another process: no link")
    l.prune(now: Double(t0) / 1e6 + 7201.8)
    precondition(l.forkedBy[200_250] == nil && l.forkedBy[200_300] != nil && l.born[200_100] == nil, "old lineage is let go")

    // The family: children, a double fork through a parent that exited, helpers it's responsible for, a chain of any
    // depth; never a process whose recorded parent started at another time than the root, or a loop
    l = Lineage()
    func by(_ parent: Int32, _ ps: Int64, _ s: Int64) -> Lineage.Link { .init(parent: parent, parentStart: ps, start: s) }
    l.forkedBy = [300: by(250, 11, 12), 400: by(250, 11, 13), 250: by(100, 10, 11), 800: by(100, 10, 30),
                  950: by(100, 9, 40), 1100: by(1200, 15, 15), 1200: by(1100, 15, 15)]
    l.answersTo = [900: by(100, 10, 14)]
    for g in 0..<40 { l.forkedBy[Int32(2000 + g + 1)] = by(g == 0 ? 100 : Int32(2000 + g), Int64(100 + g), Int64(100 + g + 1)) }
    l.forkedBy[2001] = by(100, 10, 101)
    let live = [Kin(pid: 100, ppid: 1, start: 10), Kin(pid: 200, ppid: 100, start: 11), Kin(pid: 300, ppid: 1, start: 12),
                Kin(pid: 400, ppid: 1, start: 13), Kin(pid: 800, ppid: 1, start: 30), Kin(pid: 700, ppid: 800, start: 25),
                Kin(pid: 900, ppid: 1, start: 14), Kin(pid: 950, ppid: 1, start: 40), Kin(pid: 1000, ppid: 50, start: 16),
                Kin(pid: 1100, ppid: 1, start: 15), Kin(pid: 2040, ppid: 1, start: 140)]
    let fam = family(of: [Kin(pid: 100, start: 10)], live: live, lineage: l).map(\.pid)
    precondition(fam == [200, 300, 400, 800, 900, 2040], "the family is its children, a double fork's orphans, its helpers and a 40-deep chain: \(fam)")
    precondition(family(of: [Kin(pid: 100, start: 9)], live: live, lineage: l).map(\.pid) == [950], "a root that's another process by now has only its own")

    // Real processes: one the test started in a session of its own is family; stopping, letting go and ending reach it
    func loose(_ exe: String = "/bin/sleep", holding path: String = "/dev/null", group: pid_t? = nil) -> pid_t {
        var attr: posix_spawnattr_t?
        posix_spawnattr_init(&attr)
        defer { posix_spawnattr_destroy(&attr) }
        // only the files given below; in the group given (0: a new one), in the test's own session
        posix_spawnattr_setflags(&attr, Int16((group == nil ? POSIX_SPAWN_SETSID : POSIX_SPAWN_SETPGROUP) | POSIX_SPAWN_CLOEXEC_DEFAULT))
        if let group { posix_spawnattr_setpgroup(&attr, group) }
        var quiet: posix_spawn_file_actions_t?                      // never holding the test's output open
        posix_spawn_file_actions_init(&quiet)
        defer { posix_spawn_file_actions_destroy(&quiet) }
        for fd: Int32 in [0, 1, 2] { posix_spawn_file_actions_addopen(&quiet, fd, fd == 0 ? path : "/dev/null", fd == 0 ? O_RDONLY : O_RDWR, 0) }
        var pid: pid_t = 0
        let argv: [UnsafeMutablePointer<CChar>?] = ([String]([exe, "30"])).map { strdup($0) } + [nil]
        defer { argv.forEach { free($0) } }
        precondition(posix_spawn(&pid, exe, &quiet, &attr, argv, environ) == 0, "a test process starts")
        return pid
    }
    func reap(_ pid: pid_t) -> Bool {                               // ended within 3 seconds; never leaves one behind
        var st: Int32 = 0
        for _ in 0..<300 { if waitpid(pid, &st, WNOHANG) == pid { return (st & 0x7f) == SIGKILL }; usleep(10_000) }
        kill(pid, SIGKILL); waitpid(pid, &st, 0)
        return false
    }
    // A signal lands when the process is next scheduled, so a stop or a resume is checked for up to a second.
    func soon(_ f: () -> Bool) -> Bool { for _ in 0..<100 { if f() { return true }; usleep(10_000) }; return false }
    func frozen(_ pid: pid_t) -> Bool { soon { stillFrozen(pid) } }
    func running(_ pid: pid_t) -> Bool { soon { var st: Int32 = 0; return waitpid(pid, &st, WNOHANG) == 0 && !stillFrozen(pid) } }
    let me = kinAt(getpid())!, id = getpid()
    let a = loose()
    guard var ka = family(of: [me], live: liveProcesses(), lineage: Lineage()).first(where: { $0.pid == a }) else { preconditionFailure("a child in its own session is family") }
    precondition(ka.group == a && stop(&ka) && frozen(a), "a member is frozen")
    let joiner = loose()                                            // running, in a group marked frozen, as setpgid would put it
    let thawAt = Int64(Date().timeIntervalSince1970 * 1e6) + 1
    frozenGroups[a] = ka.exe; frozenGroups[getpgid(joiner)] = ka.exe; frozenAt[a] = thawAt; frozenAt[getpgid(joiner)] = thawAt
    precondition(repeatCatch(a) && !repeatCatch(joiner), "a stopped program's late events are a repeat; a running one in a frozen group is caught in full")
    precondition(repeatCatch(a, at: thawAt - 1) && !repeatCatch(a, at: thawAt + 100_000), "an event made before the freeze is its repeat; one made after it is new")
    frozenAt[a] = (kinAt(a)?.start ?? 0) - 1
    precondition(!repeatCatch(a), "a program stopped in a group number frozen before it started isn't that catch's repeat")
    frozenGroups[a] = nil; frozenGroups[getpgid(joiner)] = nil
    kill(joiner, SIGKILL); _ = reap(joiner)
    kinLock.withLock { families[id] = [ka] }
    precondition(catchOf(Proc(pid: id, exe: "")) == id, "a signal to the caught program finds its catch")
    var target = Proc(pid: a, exe: ka.exe)
    target.start = ka.start
    let other = Proc(pid: 4242, exe: "/tmp/other")
    let snuck = e.onSignal(other, target, SIGCONT, Date())?.1
    precondition(snuck?.rule == "tamper" && snuck?.restop == a && snuck?.refreeze == 0, "letting a member go behind your back is caught, and it's frozen again")
    settle(id, SIGCONT)
    precondition(running(a) && catchOf(Proc(pid: id, exe: "")) == nil && e.onSignal(other, target, SIGCONT, Date()) == nil,
                 "letting the catch go lets its family go, and it's no longer watched")
    _ = stop(&ka)
    let bystander = loose()                                         // a number recorded once, now another program's
    kinLock.withLock { families[id] = [ka, Kin(pid: bystander, start: kinAt(bystander)!.start - 1)] }
    var member = Proc(pid: 31337, exe: "/tmp/m"); member.group = id
    _ = e.onSignal(other, member, SIGKILL, Date())
    precondition(frozen(a), "something ending one member of the group doesn't end the family")
    _ = e.onSignal(other, Proc(pid: id, exe: ""), SIGKILL, Date())
    precondition(reap(a) && catchOf(Proc(pid: id, exe: "")) == nil, "ending the program caught ends what it set loose")
    precondition(running(bystander), "but never a process that was given a recorded number later")
    kill(bystander, SIGKILL); _ = reap(bystander)

    // A group whose first program exited before the freeze (curl, in curl … | bash) is still frozen while anything is left in
    // it, so the timer that ends an unanswered catch still ends it
    let sh = Process()
    sh.executableURL = URL(fileURLWithPath: "/bin/sh")
    sh.arguments = ["-c", "/bin/sleep 30 </dev/null >/dev/null 2>&1 & exit 0"]
    precondition((try? sh.run()) != nil, "a test group starts")
    sh.waitUntilExit()
    let leaderless = sh.processIdentifier
    var shell = Proc(pid: leaderless, exe: "/bin/sh", platform: true)
    shell.group = leaderless; shell.start = 0
    precondition(freeze(shell, orGroup: true, account: getuid()).0 && soon { stillHeld("group", leaderless) },
                 "a caught program that led its group and already exited: what it left running there is frozen")
    frozenGroups[leaderless] = nil
    precondition(killpg(leaderless, SIGSTOP) == 0 && soon { stillHeld("group", leaderless) } && !stillFrozen(leaderless),
                 "a frozen group whose first program already exited still counts as frozen")
    killpg(leaderless, SIGKILL)
    precondition(soon { !stillHeld("group", leaderless) }, "and not once it's ended")

    // Finder caught after a script: each osascript is stopped as any catch is. One that shares its group with something
    // never stopped (eslogger stands in here, as an app that ran it with system() would) is stopped alone.
    let host = loose(group: 0), script = loose(group: host)
    esPID = host
    let scripts = freeze(Proc(pid: 9, exe: finderPath, platform: true), scripts: { [script] })
    esPID = 0
    precondition(scripts.0 && scripts.2 == "scripts" && frozen(script) && !soon { stillFrozen(host) } && frozenProcs[script] != nil,
                 "a script is stopped without the group it shares")
    frozenProcs = [:]
    kill(script, SIGKILL); kill(host, SIGKILL); _ = reap(script); _ = reap(host)
    // A tool caught after it already exited, as cat copying your keychain is in 3 ms: the group it ran in is frozen instead,
    // and its next copies, read after, are the same catch. Not when the group's number now leads a program that started after it.
    let lead = loose(group: 0), copier = loose("/bin/cat", group: lead)
    let copied = Int64(Date().timeIntervalSince1970 * 1e6)
    _ = reap(copier)
    var cat = Proc(pid: copier, exe: "/bin/cat", platform: true)
    cat.group = lead; cat.start = (kinAt(lead)?.start ?? copied) - 1
    precondition(!freeze(cat, orGroup: true, account: getuid()).0 && running(lead), "a group number given out again isn't frozen for a program that's gone")
    cat.start = copied
    precondition(freeze(cat, orGroup: climbRules.contains("guarded-file"), account: getuid()) == (true, lead, "group") && frozen(lead)
                 && repeatCatch(copier, group: lead, start: copied), "a tool gone before the freeze: its group is frozen, and its next copies are the same catch")
    precondition(!repeatCatch(copier, group: lead, start: frozenAt[lead]! + 1), "a program started after the freeze isn't one of its late events")
    let caughtAt = frozenAt[lead]
    usleep(2_000)
    precondition(freeze(cat, orGroup: true, again: true, account: getuid()).0 && frozenAt[lead] == caughtAt, "a repeat keeps its catch's freeze time")
    kill(lead, SIGKILL); _ = reap(lead)
    precondition(!repeatCatch(copier, group: lead, start: copied), "once that catch is ended, a new one under its number is caught in full")
    frozenGroups[lead] = nil

    // A program that deleted its own file is frozen all the same
    let dir = String(cString: realpath(NSTemporaryDirectory(), nil)) + "/deadfalld-family-\(getpid())"   // realpath keeps /private
    try? FileManager.default.removeItem(atPath: dir)
    try! FileManager.default.createDirectory(atPath: dir + "/real", withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(atPath: dir) }
    try! FileManager.default.copyItem(atPath: "/bin/sleep", toPath: dir + "/vanish")
    let sign = Process()                                            // a copy of Apple's sleep runs only once it's signed as itself
    sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
    sign.arguments = ["-s", "-", "-f", dir + "/vanish"]
    sign.standardError = FileHandle.nullDevice
    try! sign.run(); sign.waitUntilExit()
    let v = loose(dir + "/vanish")
    usleep(500_000)                                                 // running, past the loader, which still reads the file
    unlink(dir + "/vanish")
    guard var kv = family(of: [me], live: liveProcesses(), lineage: Lineage()).first(where: { $0.pid == v }) else { preconditionFailure("a self-deleted program is family") }
    precondition(execPath(v).isEmpty && stop(&kv) && frozen(v), "a program that deleted its own file is still frozen")
    kill(v, SIGKILL); _ = reap(v)

    // Started in the moment before the freeze: read after the catch, it gets what the catch got
    remember(id, roots: [me], kin: [], held: [])
    let b = loose()
    adopt(b, now: Date().timeIntervalSince1970)
    precondition(frozen(b) && kinLock.withLock({ families[id]?.map(\.pid) }) == [b], "a process forked just before the freeze is frozen when its event is read")
    settle(id, SIGKILL)
    precondition(reap(b), "an ended catch ends its late member too")
    let c = loose()
    adopt(c, now: Date().timeIntervalSince1970)
    precondition(reap(c), "one read after you ended the catch is ended too")
    kinLock.withLock { for i in watching.indices { watching[i].outcome = SIGCONT } }
    let d = loose()
    adopt(d, now: Date().timeIntervalSince1970)
    precondition(running(d), "one read after you let the catch go is left alone")
    kill(d, SIGKILL); _ = reap(d)
    kinLock.withLock { watching.removeAll() }

    // After a restart: a member still frozen comes back, one that's gone doesn't
    let r = loose()
    var kr = kinAt(r)!
    precondition(stop(&kr) && frozen(r), "a member is frozen before a restart")
    restoreFamily(["family": [kr.record, Kin(pid: r, start: kr.start + 3).record], "held": [Held(path: "/x", uid: 1, gid: 1, mode: 0o644, flags: 0, dev: 1, ino: 2).record]], id)
    precondition(kinLock.withLock({ families[id]?.map(\.pid) }) == [r] && kinLock.withLock({ heldFor[id]?.first?.ino }) == 2, "a restart keeps the family and locked files of a catch still frozen")
    kinLock.withLock { heldFor[id] = nil }
    settle(id, SIGKILL)
    precondition(reap(r), "and deciding after the restart still reaches them")

    // Files: what it has open, opened without following a link, and only its own new files qualify
    let file = dir + "/real/loot.zip"
    FileManager.default.createFile(atPath: file, contents: Data("loot".utf8), attributes: [.posixPermissions: 0o640])
    symlink(dir + "/real", dir + "/link")
    let held = open(file, O_RDONLY)
    defer { close(held) }
    precondition(openFiles(getpid()).contains(file), "a file a program has open is found")
    precondition(openExactly(dir + "/link/loot.zip") < 0 && openExactly("/var/../etc/hosts") < 0, "a link anywhere in the path is never followed")
    var st = stat()
    precondition(fstat(held, &st) == 0 && madeByFamily(st, owners: [getuid()], since: Date().timeIntervalSince1970 - 5)
                 && !madeByFamily(st, owners: [getuid()], since: Date().timeIntervalSince1970 + 100) && !madeByFamily(st, owners: [], since: 0),
                 "only a file the family made since it started, owned by one of them, is locked")
    let h = Held(path: file, uid: st.st_uid, gid: st.st_gid, mode: 0o644, flags: 0, dev: st.st_dev, ino: st.st_ino)
    precondition(Held(h.record) == h && [["uid": -1], ["mode": 65_536], ["ino": -1], ["flags": -1]].allSatisfy { Held(h.record.merging($0) { $1 }) == nil },
                 "a locked file's record with a number that doesn't fit is dropped, not a crash at every start")
    // The file locked was deleted and another put at its path. Its inode is one of the test's own, never handed out again:
    // a guessed one (ino + 1) could be a file anything else just made, and the test would hand that one over.
    let gone = dir + "/real/gone.zip"
    var g = stat()
    FileManager.default.createFile(atPath: gone, contents: nil)
    precondition(stat(gone, &g) == 0 && unlink(gone) == 0, "a test file comes and goes")
    precondition(!unlock(Held(path: file, uid: st.st_uid, gid: st.st_gid, mode: 0o644, flags: 0, dev: st.st_dev, ino: g.st_ino)),
                 "a file swapped in at the path isn't handed over")
    precondition(unlock(h) && stat(file, &st) == 0 && st.st_mode & 0o7777 == 0o644, "the file locked is given back as it was")
    Darwin.rename(file, dir + "/real/renamed.zip")
    let moved = Held(path: file, uid: h.uid, gid: h.gid, mode: 0o600, flags: 0, dev: h.dev, ino: h.ino)
    precondition(unlock(moved) && stat(dir + "/real/renamed.zip", &st) == 0 && st.st_mode & 0o7777 == 0o600, "a locked file renamed since is still given back")
    Darwin.rename(dir + "/real/renamed.zip", file)
    link(file, dir + "/real/second")
    precondition(fstat(held, &st) == 0 && !madeByFamily(st, owners: [getuid()], since: 0) && !unlock(h), "a file with a second name is neither locked nor given back")
    unlink(dir + "/real/second")
    if getuid() != 0 {
        chmod(file, 0o644)
        precondition(lock(file, owners: [getuid()], since: 0) == nil && stat(file, &st) == 0 && st.st_uid == getuid() && st.st_mode & 0o7777 == 0o644,
                     "a lock that can't finish leaves the file as it was")
    }

    // What gets locked: a new file in a temporary folder only the family holds; never the bait, an old file, one another
    // program also holds, or one outside the temporary folders
    let shared = dir + "/real/shared.zip", outside = NSHomeDirectory() + "/Library/Caches/deadfalld-family-\(getpid()).zip"
    FileManager.default.createFile(atPath: shared, contents: Data("x".utf8))
    FileManager.default.createFile(atPath: outside, contents: Data("x".utf8))
    defer { unlink(outside) }
    let mine = open(shared, O_RDONLY), hosts = open("/etc/hosts", O_RDONLY), home = open(outside, O_RDONLY)
    defer { close(mine); close(hosts); close(home) }
    let holder = loose(holding: shared)
    for _ in 0..<100 { if openFiles(holder).contains(shared) { break }; usleep(10_000) }        // until the holder has it open
    let picked = staged([me], except: { _ in false }), spared = staged([me], except: { $0 == file })
    kill(holder, SIGKILL); _ = reap(holder)
    precondition(picked.contains(file) && !picked.contains(shared) && !picked.contains("/etc/hosts") && !picked.contains(outside) && !spared.contains(file),
                 "only a new file in a temporary folder that nothing else holds is locked, and never the bait (\(picked.filter { $0.hasPrefix(dir) }))")
    // Newest first, in one look through every process: 40 fillers a stealer opened before it packed don't hide its loot
    let fds = ((0..<40).map { dir + "/real/a\($0).zip" } + [dir + "/real/zz-loot.zip"]).map { f in
        FileManager.default.createFile(atPath: f, contents: Data("x".utf8)); return open(f, O_RDONLY)
    }
    defer { fds.forEach { close($0) } }
    let packing = Date(), packed = staged([me], except: { _ in false })
    precondition(packed.contains(dir + "/real/zz-loot.zip") && -packing.timeIntervalSinceNow < 2, "a stealer's loot is locked past the fillers it opened first, in time")
}
