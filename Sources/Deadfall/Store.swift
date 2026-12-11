import Foundation
import SQLite3

private let TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

private func col(_ st: OpaquePointer, _ i: Int32) -> String {
    sqlite3_column_text(st, i).map { String(cString: $0) } ?? ""
}
private func blob(_ st: OpaquePointer, _ i: Int32) -> Data? {
    guard let p = sqlite3_column_blob(st, i) else { return nil }
    return Data(bytes: p, count: Int(sqlite3_column_bytes(st, i)))
}
private func int(_ st: OpaquePointer, _ i: Int32) -> Int { Int(sqlite3_column_int64(st, i)) }

private func bind(_ st: OpaquePointer, _ values: [Any?]) {
    for (i, v) in values.enumerated() {
        let idx = Int32(i + 1)
        switch v {
        case let s as String: sqlite3_bind_text(st, idx, s, -1, TRANSIENT)
        case let n as Int: sqlite3_bind_int64(st, idx, Int64(n))
        case let n as Int64: sqlite3_bind_int64(st, idx, n)
        case let d as Double: sqlite3_bind_double(st, idx, d)
        case let b as Data: _ = b.withUnsafeBytes { sqlite3_bind_blob(st, idx, $0.baseAddress, Int32(b.count), TRANSIENT) }
        default: sqlite3_bind_null(st, idx)
        }
    }
}

/// Deadfall's database, kept deliberately small:
///  - files:   one row per file ever inspected: directory id, name, size, modified time (ns),
///             raw 32-byte SHA-256, and the rule/ClamAV versions it was last cleared at.
///             An unchanged file is never read again; a known hash is never rule-scanned twice.
///  - dirs:    each directory path stored once.
///  - hashes:  known-malware SHA-256s (raw bytes) pointing at a shared family-name table.
///  - vt:      VirusTotal answers per hash, so a lookup never spends API credits twice.
///  - net:     the Network page's history: each connection or open port once, first and last seen.
final class Store: @unchecked Sendable {
    static let shared = Store()
    static let sources = ["MalwareBazaar": 1, "You": 2, "ThreatFox": 3, "SelfTest": 9]
    private var db: OpaquePointer?
    private let lock = NSLock()
    private var dirIDs: [String: Int] = [:]
    private var nameIDs: [String: Int] = [:]

    var url: URL { Paths.support.appending(path: "deadfall.sqlite") }

    init() {
        try? FileManager.default.createDirectory(at: Paths.support, withIntermediateDirectories: true)
        try? FileManager.default.removeItem(at: Paths.support.appending(path: "threats.sqlite"))     // pre-0.2 layout
        try? FileManager.default.removeItem(at: Paths.support.appending(path: "threats.sqlite-wal"))
        try? FileManager.default.removeItem(at: Paths.support.appending(path: "threats.sqlite-shm"))
        sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil)
        exec("""
        PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA auto_vacuum=INCREMENTAL;
        CREATE TABLE IF NOT EXISTS dirs(id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS files(dir INTEGER, name TEXT, size INTEGER, mtime INTEGER, sha BLOB,
                                         rules INTEGER, clam INTEGER, PRIMARY KEY(dir, name)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS names(id INTEGER PRIMARY KEY, text TEXT UNIQUE NOT NULL);
        CREATE TABLE IF NOT EXISTS hashes(sha BLOB PRIMARY KEY, name INTEGER, source INTEGER) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS vt(sha BLOB PRIMARY KEY, flagged INTEGER, total INTEGER, at INTEGER, detail TEXT) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS ignored(sha BLOB PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS apps(path TEXT PRIMARY KEY, stamp INTEGER, sig INTEGER) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS net(key TEXT PRIMARY KEY, process TEXT, path TEXT, what TEXT, listening INTEGER,
                                       first INTEGER, last INTEGER, opened INTEGER) WITHOUT ROWID;
        """)
        // Verdicts saved before self-signed apps got their own code called them "Apple". Forget them once.
        if meta("apps.version") != "2" { exec("DELETE FROM apps"); setMeta("apps.version", "2") }
    }

    func exec(_ sql: String) {
        lock.lock(); defer { lock.unlock() }
        sqlite3_exec(db, sql, nil, nil, nil)
    }

    private func query<T>(_ sql: String, _ values: [Any?] = [], _ row: (OpaquePointer) -> T) -> [T] {
        lock.lock(); defer { lock.unlock() }
        return unlockedQuery(sql, values, row)
    }

    private func unlockedQuery<T>(_ sql: String, _ values: [Any?], _ row: (OpaquePointer) -> T) -> [T] {
        var st: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &st, nil) == SQLITE_OK, let st else { return [] }
        defer { sqlite3_finalize(st) }
        bind(st, values)
        var out: [T] = []
        while sqlite3_step(st) == SQLITE_ROW { out.append(row(st)) }
        return out
    }

    /// Runs one statement per row inside a transaction; returns how many rows changed.
    @discardableResult
    func batch(_ sql: String, _ rows: [[Any?]]) -> Int {
        lock.lock(); defer { lock.unlock() }
        let before = sqlite3_total_changes(db)
        sqlite3_exec(db, "BEGIN", nil, nil, nil)
        var st: OpaquePointer?
        if sqlite3_prepare_v2(db, sql, -1, &st, nil) == SQLITE_OK, let st {
            for r in rows { sqlite3_reset(st); sqlite3_clear_bindings(st); bind(st, r); sqlite3_step(st) }
            sqlite3_finalize(st)
        }
        sqlite3_exec(db, "COMMIT", nil, nil, nil)
        return Int(sqlite3_total_changes(db) - before)
    }

    // MARK: File memory

    struct FileRow { let size: Int64; let mtime: Int64; let sha: Data?; let rules: Int; let clam: Int }

    func dirID(_ path: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        if let id = dirIDs[path] { return id }
        _ = unlockedQuery("INSERT OR IGNORE INTO dirs(path) VALUES(?)", [path]) { _ in () }
        let id = unlockedQuery("SELECT id FROM dirs WHERE path=?", [path]) { int($0, 0) }.first ?? 0
        dirIDs[path] = id
        return id
    }

    func files(in dir: Int) -> [String: FileRow] {
        var out: [String: FileRow] = [:]
        for (name, row) in query("SELECT name, size, mtime, sha, rules, clam FROM files WHERE dir=?", [dir], {
            (col($0, 0), FileRow(size: sqlite3_column_int64($0, 1), mtime: sqlite3_column_int64($0, 2), sha: blob($0, 3),
                                rules: int($0, 4), clam: int($0, 5)))
        }) { out[name] = row }
        return out
    }

    func remember(_ rows: [(dir: Int, name: String, size: Int64, mtime: Int64, sha: Data, rules: Int, clam: Int)]) {
        batch("INSERT OR REPLACE INTO files VALUES(?,?,?,?,?,?,?)", rows.map { [$0.dir, $0.name, $0.size, $0.mtime, $0.sha, $0.rules, $0.clam] })
    }

    func forget(dir: Int, names: [String]) { batch("DELETE FROM files WHERE dir=? AND name=?", names.map { [dir, $0] }) }

    func forgetVerdicts() { exec("UPDATE files SET rules=0, clam=0") }

    /// Folds the write-ahead log back in and returns freed pages, so the file on disk stays minimal.
    func compact() { exec("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA incremental_vacuum;") }

    func forgetTree(_ path: String) {
        let under = path + "/"
        batch("DELETE FROM files WHERE dir IN (SELECT id FROM dirs WHERE path=? OR substr(path, 1, ?)=?)", [[path, under.unicodeScalars.count, under]])
        batch("DELETE FROM dirs WHERE path=? OR substr(path, 1, ?)=?", [[path, under.unicodeScalars.count, under]])
        lock.withLock { dirIDs = [:] }
    }

    /// Hashes already cleared by this rule version: another file with the same bytes needs no rule scan.
    func clearedHashes(rules: Int) -> Set<Data> {
        Set(query("SELECT DISTINCT sha FROM files WHERE rules=?", [rules]) { blob($0, 0) ?? Data() })
    }

    /// Cached code-signature verdict for an app bundle, keyed by its executable's mtime and size.
    func appVerdict(_ path: String, stamp: Int64) -> Int? {
        query("SELECT sig FROM apps WHERE path=? AND stamp=?", [path, stamp]) { int($0, 0) }.first
    }
    func saveApp(_ path: String, stamp: Int64, sig: Int) { batch("INSERT OR REPLACE INTO apps VALUES(?,?,?)", [[path, stamp, sig]]) }

    var fileCount: Int { query("SELECT COUNT(*) FROM files") { int($0, 0) }.first ?? 0 }

    var diskSize: Int {
        ["", "-wal", "-shm"].reduce(0) { sum, s in
            sum + ((try? FileManager.default.attributesOfItem(atPath: url.path + s)[.size] as? Int) ?? 0)
        }
    }

    // MARK: Known-bad hashes

    private func nameID(_ name: String) -> Int {   // call with lock held
        if let id = nameIDs[name] { return id }
        _ = unlockedQuery("INSERT OR IGNORE INTO names(text) VALUES(?)", [name]) { _ in () }
        let id = unlockedQuery("SELECT id FROM names WHERE text=?", [name]) { int($0, 0) }.first ?? 0
        nameIDs[name] = id
        return id
    }

    @discardableResult
    func addHashes(_ rows: [(sha: String, name: String)], source: String) -> Int {
        let src = Self.sources[source] ?? 0
        let valid = rows.compactMap { r in Data(hex: r.sha).map { ($0, r.name) } }
        lock.lock()
        let named = valid.map { [$0.0, nameID($0.1), src] as [Any?] }
        lock.unlock()
        return batch("INSERT OR IGNORE INTO hashes VALUES(?,?,?)", named)
    }

    /// Every remembered file whose hash now matches the malware list. Runs in milliseconds,
    /// so new threat intel is checked against everything Deadfall has ever seen without rescanning.
    func retroHunt() -> [(path: String, sha: Data, name: String, source: String)] {
        let names = Dictionary(uniqueKeysWithValues: Self.sources.map { ($0.value, $0.key) })
        return query("""
        SELECT d.path, f.name, f.sha, n.text, h.source FROM files f JOIN hashes h ON h.sha = f.sha
        JOIN names n ON n.id = h.name JOIN dirs d ON d.id = f.dir
        """) { (col($0, 0) + "/" + col($0, 1), blob($0, 2) ?? Data(), col($0, 3), names[int($0, 4)] ?? "Hash list") }
    }

    func hashCounts() -> [String: Int] {
        let names = Dictionary(uniqueKeysWithValues: Self.sources.map { ($0.value, $0.key) })
        return Dictionary(query("SELECT source, COUNT(*) FROM hashes GROUP BY source") { (names[int($0, 0)] ?? "?", int($0, 1)) },
                          uniquingKeysWith: +)
    }

    func deleteHashes(source: String) { batch("DELETE FROM hashes WHERE source=?", [[Self.sources[source] ?? -1]]) }

    // MARK: VirusTotal cache

    func cachedVT(_ sha: Data) -> (flagged: Int, total: Int, at: Date, detail: String)? {
        query("SELECT flagged, total, at, detail FROM vt WHERE sha=?", [sha]) {
            (int($0, 0), int($0, 1), Date(timeIntervalSince1970: Double(int($0, 2))), col($0, 3))
        }.first
    }

    func saveVT(_ sha: Data, flagged: Int, total: Int, detail: String) {
        batch("INSERT OR REPLACE INTO vt VALUES(?,?,?,?,?)", [[sha, flagged, total, Int(Date().timeIntervalSince1970), detail]])
    }

    // MARK: Ignore list

    func ignore(_ sha: Data) { batch("INSERT OR IGNORE INTO ignored VALUES(?)", [[sha]]) }
    func ignoredHashes() -> Set<Data> { Set(query("SELECT sha FROM ignored") { blob($0, 0) ?? Data() }) }

    // MARK: Metadata

    // MARK: Network history: each connection or open port once, with when it was first and last seen

    struct NetRow: Sendable { let key, process, path, what: String; let listening: Bool }
    struct NetSignal: Identifiable, Sendable {
        let id, process, path, what: String
        let listening: Bool
        let first, last: Date
        let opened: Int                 // how many separate times it was seen opening
    }

    /// Adds what one check saw. `new` says whether a row wasn't there at the check before, so it counts as opened again.
    func recordNet(_ rows: [NetRow], new: (String) -> Bool, at now: Date) {
        let t = Int64(now.timeIntervalSince1970)
        _ = batch("INSERT INTO net VALUES(?1,?2,?3,?4,?5,?6,?6,1) ON CONFLICT(key) DO UPDATE SET last=?6, opened=opened+?7",
                  rows.map { [$0.key, $0.process, $0.path, $0.what, $0.listening ? 1 : 0, t, new($0.key) ? 1 : 0] })
        // Limit: keeps the newest 5,000; a full log of every connection belongs in a real flow logger.
        exec("DELETE FROM net WHERE key NOT IN (SELECT key FROM net ORDER BY last DESC LIMIT 5000)")
    }
    func netHistory(limit: Int) -> [NetSignal] {
        query("SELECT key, process, path, what, listening, first, last, opened FROM net ORDER BY last DESC LIMIT ?", [limit]) {
            NetSignal(id: col($0, 0), process: col($0, 1), path: col($0, 2), what: col($0, 3), listening: int($0, 4) != 0,
                      first: Date(timeIntervalSince1970: TimeInterval(int($0, 5))), last: Date(timeIntervalSince1970: TimeInterval(int($0, 6))),
                      opened: int($0, 7))
        }
    }
    func netCount() -> Int { query("SELECT count(*) FROM net") { int($0, 0) }.first ?? 0 }
    func clearNet() { exec("DELETE FROM net") }

    func meta(_ key: String) -> String? { query("SELECT value FROM meta WHERE key=?", [key]) { col($0, 0) }.first }
    func setMeta(_ key: String, _ value: String) { batch("INSERT OR REPLACE INTO meta VALUES(?,?)", [[key, value]]) }
}

extension Data {
    init?(hex: String) {
        let s = hex.trimmingCharacters(in: .whitespaces).lowercased()
        // ASCII only: isHexDigit also passes fullwidth digits, which UInt8(_:radix:) can't read.
        guard s.count == 64, s.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        var bytes = [UInt8](), i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            bytes.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        self.init(bytes)
    }
    var hex: String { Deadfall.hex(self) }
}

/// Writes a small SQLite file (used for realistic decoy browser databases).
func writeSQLite(_ url: URL, _ statements: [String], rows: [(String, [Any?])]) {
    var db: OpaquePointer?
    guard sqlite3_open(url.path, &db) == SQLITE_OK else { return }
    defer { sqlite3_close(db) }
    for s in statements { sqlite3_exec(db, s, nil, nil, nil) }
    for (sql, values) in rows {
        var st: OpaquePointer?
        if sqlite3_prepare_v2(db, sql, -1, &st, nil) == SQLITE_OK, let st {
            bind(st, values); sqlite3_step(st); sqlite3_finalize(st)
        }
    }
}
