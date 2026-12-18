// deadfall-drill: harmless re-enactments of what Mac malware does, for Deadfall's fire drill.
//
// Every step aims only at fake data: Deadfall's decoys, the cage's trash files, and test files this
// program makes under names starting with "deadfall-drill" or "Deadfall Drill", which Deadfall deletes
// afterwards. Nothing leaves the Mac: the upload goes to 127.0.0.1 port 9, where nothing listens, and
// the "miner" has no pool to talk to. Keystrokes are never recorded. No step asks for a password.
import AppKit
import CoreGraphics

let args = Array(CommandLine.arguments.dropFirst())
let home = String(cString: getpwuid(getuid())!.pointee.pw_dir)        // the real home, whatever $HOME says
let fm = FileManager.default

/// Starts a program with no output, in this drill's process group (Process gives each its own, so a tool Deadfall froze
/// outlived the step, and its catch couldn't be told apart from a stranger's), or in a session of its own if asked.
func spawn(_ exe: String, _ a: [String], newSession: Bool = false) -> pid_t? {
    var attr: posix_spawnattr_t?
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    if newSession { posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID)) }
    var fa: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&fa)
    defer { posix_spawn_file_actions_destroy(&fa) }
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0)
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0)
    let argv: [UnsafeMutablePointer<CChar>?] = ([exe] + a).map { strdup($0) } + [nil]
    defer { argv.forEach { free($0) } }
    var pid: pid_t = 0
    return posix_spawn(&pid, exe, &fa, &attr, argv, environ) == 0 ? pid : nil
}

@discardableResult
func run(_ exe: String, _ a: [String]) -> Int32 {
    guard let pid = spawn(exe, a) else { return -1 }
    var status: Int32 = 0
    while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
    return (status >> 8) & 0xff
}

/// Stay alive long enough to be caught, as real malware would.
func linger(_ seconds: UInt32 = 6) { sleep(seconds) }

/// The escape step's folder: when the decoy was read, the uploader's last sign of life, its pid and its loot. In your own
/// temporary folder, which only you can open, so another account on the Mac can't plant links in it.
let escapeDir = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "deadfall-drill-escape").path
func stamp(_ name: String) { try? "\(Date().timeIntervalSince1970)".write(toFile: escapeDir + "/" + name, atomically: true, encoding: .utf8) }

/// Starts this program again with other arguments, in a session of its own if asked, and doesn't wait for it.
func spawnSelf(_ a: [String], newSession: Bool) -> Bool {
    // Its own file, never argv[0]: whoever starts the drill picks argv[0], and could have it start anything.
    var path = [CChar](repeating: 0, count: 4096)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { return false }
    return spawn(String(cString: path), a, newSession: newSession) != nil
}

switch args.first {
case "decoy":
    // Reads the first bytes of one of Deadfall's decoys, the way a stealer sweeps wallets and keys.
    guard args.count > 1, let h = FileHandle(forReadingAtPath: args[1]) else { exit(2) }
    _ = try? h.read(upToCount: 64)
    linger()

case "prompt":
    // Sends osascript the text of a fake password prompt, wrapped in "if false" so no dialog ever shows.
    run("/usr/bin/osascript", ["-e", "if false then display dialog \"Deadfall drill\" default answer \"\" with hidden answer"])
    linger()

case "dscl":
    // Tests a password the way stealers confirm a captured one, against an account that doesn't exist.
    run("/usr/bin/dscl", [".", "authonly", "deadfall-drill-nobody", "not-a-password"])
    linger()

case "keychain":
    // Asks for a browser's Safe Storage key, by a name no keychain item has: no prompt, nothing returned.
    run("/usr/bin/security", ["find-generic-password", "-w", "-s", "Deadfall Drill Safe Storage"])
    linger()

case "exfil":
    // Packs a note into a zip in /tmp and uploads it to this Mac's own discard port.
    // /tmp is shared: the folder must be a real one of yours, and the zip new, so no one else's link can point it elsewhere.
    mkdir("/tmp/deadfall-drill", 0o700)
    var st = stat()
    guard lstat("/tmp/deadfall-drill", &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid() else { exit(5) }
    unlink("/tmp/deadfall-drill/loot.zip")
    let zip = open("/tmp/deadfall-drill/loot.zip", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard zip >= 0 else { exit(5) }
    let note = Array("This is a Deadfall drill. Nothing real was taken.".utf8)
    _ = write(zip, note, note.count)
    close(zip)
    run("/usr/bin/curl", ["-s", "-m", "2", "-F", "file=@/tmp/deadfall-drill/loot.zip", "http://127.0.0.1:9/"])
    linger()

case "persist":
    // Writes a startup item that points at a program that doesn't exist. It's never loaded.
    let plist: [String: Any] = ["Label": "local.deadfall.drill", "ProgramArguments": ["/tmp/deadfall-drill/agent"], "RunAtLoad": false]
    let url = URL(fileURLWithPath: home + "/Library/LaunchAgents/local.deadfall.drill.plist")
    try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: url)
    linger()

case "ransom":
    // Makes twelve test files of its own, then overwrites each with random bytes, the way ransomware encrypts.
    let dir = home + "/Pictures/Deadfall Drill"
    try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
    let files = (1...12).map { "\(dir)/holiday-\($0).txt" }
    for f in files { try? Data(String(repeating: "A test photo caption for the Deadfall drill. ", count: 40).utf8).write(to: URL(fileURLWithPath: f)) }
    for f in files {
        try? Data((0..<4096).map { _ in UInt8.random(in: 0...255) }).write(to: URL(fileURLWithPath: f))
        usleep(60_000)
    }
    linger()

case "keylog":
    // Holds a listen-only keyboard tap. The callback passes every event through untouched; nothing is kept.
    guard CGPreflightListenEventAccess() else { exit(3) }                // macOS Input Monitoring said no
    let mask = CGEventMask(1 << CGEventType.keyDown.rawValue)
    guard let tap = CGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap, options: .listenOnly,
                                      eventsOfInterest: mask, callback: { _, _, e, _ in Unmanaged.passUnretained(e) }, userInfo: nil)
    else { exit(3) }
    CFRunLoopAddSource(CFRunLoopGetCurrent(), CFMachPortCreateRunLoopSource(nil, tap, 0), .commonModes)
    CFRunLoopRunInMode(.defaultMode, 12, false)

case "mine":
    // Keeps two cores busy for up to 20 seconds, started with a pool address on this Mac, where no pool runs.
    for _ in 0..<2 {
        Thread.detachNewThread {
            var x: UInt64 = 0
            while true { x &+= 1; if x == 0 { print(x) } }
        }
    }
    linger(20)

case "download":
    // Drops a fake stealer script (never made runnable) and the standard EICAR antivirus test file into Downloads.
    let d = home + "/Downloads/"
    try? "#!/bin/sh\n# Deadfall drill: a fake stealer script. It is not executable and does nothing.\nosascript -e 'display dialog \"macOS needs your password\" default answer \"\" with hidden answer'\n"
        .write(toFile: d + "deadfall-drill-update.sh", atomically: true, encoding: .utf8)
    try? #"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#.write(toFile: d + "deadfall-drill-eicar.com", atomically: true, encoding: .utf8)

case "steal":
    // Only inside Deadfall's cage: reads browser, wallet and key files the way a stealer does. It refuses to run
    // unless the real home folder is walled off, so it can never touch real data.
    guard opendir(home) == nil, let fake = ProcessInfo.processInfo.environment["HOME"], fake != home else {
        print("deadfall-drill steal only runs inside Deadfall's cage"); exit(2)
    }
    for rel in ["Library/Application Support/Google/Chrome/Default/Login Data", "Library/Application Support/Google/Chrome/Local State",
                "Library/Application Support/Exodus/exodus.wallet/seed.seco", ".ssh/id_rsa", ".aws/credentials"] {
        _ = fm.contents(atPath: fake + "/" + rel)
    }
    _ = fm.contents(atPath: home + "/.ssh/id_rsa")                     // the real one: the cage denies this
    linger()

case "clip":
    // Plays both parts with made-up addresses: you copying one, then a clipper swapping in its own 0.4 s later.
    // Deadfall saves your clipboard before this step and puts it back after.
    let pb = args.count > 1 ? NSPasteboard(name: .init(args[1])) : NSPasteboard.general
    for address in ["0xdeadfa11000000000000000000000000000000a1", "0xdeadfa11000000000000000000000000000000b2"] {
        pb.clearContents()
        pb.setString(address, forType: .string)
        usleep(400_000)
    }
    linger()

case "extension":
    // The sideload channel adware uses: a file telling a Chrome-family browser to install an extension on its next start.
    // It points at a package that doesn't exist, so even a browser starting right now installs nothing.
    guard args.count > 1, fm.fileExists(atPath: args[1]) else { exit(2) }
    let dir = args[1] + "/External Extensions"
    try? fm.createDirectory(atPath: dir, withIntermediateDirectories: false)
    fm.createFile(atPath: dir + "/deadfaaabbbbccccddddeeeeffffgggg.json",
                  contents: Data(#"{"external_crx": "/tmp/deadfall-drill/helper.crx", "external_version": "1.0"}"#.utf8))
    linger()

case "escape":
    // Sets an uploader loose the way stealers detach one (a session of its own, then handed to launchd), waits until it's
    // running, then reads a decoy. Deadfall should freeze the uploader with the reader, and lock what it was about to send.
    guard args.count > 1, let h = FileHandle(forReadingAtPath: args[1]) else { exit(2) }
    try? fm.removeItem(atPath: escapeDir)
    try? fm.createDirectory(atPath: escapeDir, withIntermediateDirectories: true)
    guard spawnSelf(["escape-child"], newSession: true) else { exit(4) }
    for _ in 0..<300 where !fm.fileExists(atPath: escapeDir + "/beat") { usleep(10_000) }
    stamp("read")
    _ = try? h.read(upToCount: 64)
    linger()

case "escape-child":
    // Starts the uploader and exits at once, so launchd adopts it and nothing ties it to the reader but its history.
    exit(spawnSelf(["escape-uploader"], newSession: false) ? 0 : 4)

case "escape-uploader":
    // Keeps a note open as its loot and knocks on this Mac's discard port, noting the time every two milliseconds while it runs.
    // It gives up after 20 seconds on its own, caught or not.
    try? "\(getpid())".write(toFile: escapeDir + "/pid", atomically: true, encoding: .utf8)
    let loot = open(escapeDir + "/loot.zip", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    let note = Array("This is a Deadfall drill. Nothing real was taken.".utf8)
    for i in 0..<10_000 {
        _ = pwrite(loot, note, note.count, 0)
        stamp("beat")
        if i % 50 == 0 {
            let s = socket(AF_INET, SOCK_STREAM, 0)
            var a = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET), sin_port: in_port_t(9).bigEndian,
                                sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")), sin_zero: (0, 0, 0, 0, 0, 0, 0, 0))
            _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            close(s)
        }
        usleep(2_000)
    }

default:
    print("usage: deadfall-drill decoy PATH | prompt | dscl | keychain | exfil | persist | ransom | keylog | mine | download | steal | clip [PASTEBOARD] | extension BROWSER-DIR | escape PATH")
    exit(64)
}
