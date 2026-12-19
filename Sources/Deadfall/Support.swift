import Foundation
import Security
import CryptoKit

enum Paths {
    static let home = FileManager.default.homeDirectoryForCurrentUser
    /// The self-test keeps its scan memory and rules in a folder of its own: the helper guards the real one from any other copy.
    static let support = CommandLine.arguments.contains("--selftest")
        ? FileManager.default.temporaryDirectory.appending(path: "deadfall-selftest-data-\(getpid())")
        : home.appending(path: "Library/Application Support/Deadfall")
    static let rules = support.appending(path: "Rules")
    static let quarantine = support.appending(path: "Quarantine")

    static let systemSupport = URL(fileURLWithPath: "/Library/Application Support/Deadfall")
    static let incidents = systemSupport.appending(path: "incidents.jsonl")
    static let daemonStatus = systemSupport.appending(path: "status.json")
    /// The Tripwire settings the helper was installed with, root's copy: UserDefaults can be rewritten by any program running as you.
    static let rootSettings = systemSupport.appending(path: "settings.json")
    /// Root writes it at the start of every script that changes the helper and removes it at the end, so the helper
    /// knows that script is you applying settings, not malware changing Deadfall. Only root can write in this folder.
    static let applying = systemSupport.appending(path: ".applying")
    static let daemonLabel = "local.deadfall.daemon"
    static let daemonBinary = "/Library/PrivilegedHelperTools/local.deadfall.daemon"
    static let daemonPlist = "/Library/LaunchDaemons/local.deadfall.daemon.plist"

    static let yara = "/opt/homebrew/bin/yara"
    static let yarac = "/opt/homebrew/bin/yarac"
    static let clamscan = "/opt/homebrew/bin/clamscan"
    static let freshclam = "/opt/homebrew/bin/freshclam"
    static let sigtool = "/opt/homebrew/bin/sigtool"
    static let clamDB = "/opt/homebrew/var/lib/clamav"
    static let xprotect = "/Library/Apple/System/Library/CoreServices/XProtect.bundle"
}

// MARK: - Processes

struct ShellResult {
    var status: Int32
    var out: String
    var err: String
    var ok: Bool { status == 0 }
}

/// `started` gets the running process, for a caller that may need to end it early.
@discardableResult
func sh(_ exe: String, _ args: [String] = [], started: (Process) -> Void = { _ in }) -> ShellResult {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    let out = Pipe(), err = Pipe()
    p.standardOutput = out
    p.standardError = err
    do { try p.run() } catch { return ShellResult(status: -1, out: "", err: error.localizedDescription) }
    started(p)
    var errData = Data()
    let done = DispatchSemaphore(value: 0)
    DispatchQueue.global().async { errData = err.fileHandleForReading.readDataToEndOfFile(); done.signal() }
    let outData = out.fileHandleForReading.readDataToEndOfFile()
    done.wait()
    p.waitUntilExit()
    return ShellResult(status: p.terminationStatus, out: String(decoding: outData, as: UTF8.self),
                       err: String(decoding: errData, as: UTF8.self))
}

/// Whether a process is paused (SIGSTOP). Short info works on root's processes too, where PROC_PIDTBSDINFO gets EPERM.
nonisolated func isStopped(_ pid: Int32) -> Bool {
    var info = proc_bsdshortinfo()
    let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
    return pid > 0 && proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size && info.pbsi_status == UInt32(SSTOP)
}

func shAsync(_ exe: String, _ args: [String] = []) async -> ShellResult {
    await Task.detached { sh(exe, args) }.value
}

func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

/// Runs a shell script as root. macOS shows its own password dialog; Deadfall never sees the password.
/// `prompt` is said in macOS's password dialog, above the password.
/// Admin scripts still running: Deadfall mustn't reopen under one, which would leave its password dialog behind.
@MainActor var adminInFlight = 0

@MainActor func runAsAdmin(_ lines: [String], prompt: String? = nil) async -> ShellResult {
    adminInFlight += 1
    defer { adminInFlight -= 1 }
    func quoted(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
    let asking = prompt.map { " with prompt " + quoted($0) } ?? ""
    return await shAsync("/usr/bin/osascript", ["-e", "do shell script \(quoted(lines.joined(separator: "; "))) with administrator privileges" + asking])
}

// MARK: - API keys live in the login keychain, never on disk

enum Secrets {
    static let service = "local.deadfall.app"

    /// Each account's value as last read or written, a missing one too. Views ask on every redraw, and every keychain
    /// read opens the login keychain's file. The keychain stays the only place a key is stored.
    private static let lock = NSLock()
    nonisolated(unsafe) private static var cache: [String: String?] = [:]

    /// `read` is the keychain; the self-test passes its own, so it never opens yours.
    static func get(_ account: String, read: (String) -> String? = Secrets.read) -> String? {
        if let known = lock.withLock({ cache[account] }) { return known }
        let value = read(account)
        lock.withLock { _ = cache.updateValue(value, forKey: account) }
        return value
    }

    private static func read(_ account: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: account, kSecReturnData as String: true]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        let s = String(decoding: d, as: UTF8.self)
        return s.isEmpty ? nil : s
    }

    static func set(_ account: String, _ value: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = Data(value.utf8)
        let stored = !value.isEmpty && SecItemAdd(add as CFDictionary, nil) == errSecSuccess
        lock.withLock { _ = cache.updateValue(stored ? value : nil, forKey: account) }
    }
}

// MARK: - Files

private let hexDigits = Array("0123456789abcdef".utf8)

func hex(_ bytes: some Sequence<UInt8>) -> String {
    var out = [UInt8]()
    for b in bytes { out.append(hexDigits[Int(b >> 4)]); out.append(hexDigits[Int(b & 0xF)]) }
    return String(decoding: out, as: UTF8.self)
}

/// SHA-256 with 1 MB sequential reads: full SSD speed and flat memory, where mmap page-faults 16 KB at a time.
func digest(_ path: String) -> Data? {
    let fd = open(path, O_RDONLY)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var hasher = SHA256()
    let size = 1 << 20
    let buf = UnsafeMutableRawBufferPointer.allocate(byteCount: size, alignment: 16)
    defer { buf.deallocate() }
    while true {
        let n = read(fd, buf.baseAddress, size)
        if n < 0 { return nil }
        if n == 0 { break }
        hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: buf[0..<n]))
    }
    return Data(hasher.finalize())
}

func sha256(of url: URL) -> String? { digest(url.path)?.hex }

enum Signature: Equatable {
    case apple, developer(String), adhoc, unsigned, broken, selfSigned

    var label: String {
        switch self {
        case .apple: "Apple"
        case .developer(let team): "Developer \(team)"
        case .adhoc: "Ad-hoc signed"
        case .unsigned: "Unsigned"
        case .broken: "Signature broken"
        case .selfSigned: "Self-signed"
        }
    }
    var trusted: Bool {
        switch self { case .apple, .developer: true; default: false }
    }
}

/// Checks the code signature. Resource sealing is skipped so large apps check in milliseconds.
func signature(of url: URL) -> Signature {
    var code: SecStaticCode?
    guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return .unsigned }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let d = info as? [String: Any], d[kSecCodeInfoIdentifier as String] != nil else { return .unsigned }
    let valid = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil)
    if valid != errSecSuccess { return .broken }
    let flags = (d[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    if flags & 0x2 != 0 { return .adhoc }
    // A team or no team proves nothing alone: anyone can make a certificate. Only Apple's chain makes it count.
    if let team = d[kSecCodeInfoTeamIdentifier as String] as? String, satisfies(code, "anchor apple generic") { return .developer(team) }
    return satisfies(code, "anchor apple") ? .apple : .selfSigned
}

/// True when the code meets a code-signing requirement such as "anchor apple". Resources aren't re-checked.
func satisfies(_ code: SecStaticCode, _ requirement: String) -> Bool {
    var req: SecRequirement?
    guard SecRequirementCreateWithString(requirement as CFString, [], &req) == errSecSuccess, let req else { return false }
    return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), req) == errSecSuccess
}

extension Date {
    var relative: String {
        abs(timeIntervalSinceNow) < 60 ? "just now" : RelativeDateTimeFormatter().localizedString(for: self, relativeTo: .now)
    }
}

extension Int {
    var grouped: String { formatted(.number.grouping(.automatic)) }
}

/// Starts a program in a new session and process group, so killpg(pid, …) ends it and everything it started.
func spawnGroup(_ args: [String], env: [String: String] = ProcessInfo.processInfo.environment, cwd: String? = nil) throws -> pid_t {
    var attr: posix_spawnattr_t?
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    // Its own session, not only its own group: a program in another session can't join Deadfall's group (setpgid) and
    // borrow the window the helper opens for the group applying Deadfall's settings.
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID))
    var actions: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    if let cwd { posix_spawn_file_actions_addchdir(&actions, cwd) }
    let cArgs = args.map { strdup($0) } + [nil], cEnv = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
    defer { (cArgs + cEnv).forEach { free($0) } }
    var pid: pid_t = 0
    let rc = posix_spawn(&pid, args[0], &actions, &attr, cArgs, cEnv)
    guard rc == 0 else { throw POSIXError(POSIXErrorCode(rawValue: rc) ?? .EPERM) }
    return pid
}
