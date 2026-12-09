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

@discardableResult
func run(_ exe: String, _ a: [String]) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = a
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return -1 }
    p.waitUntilExit()
    return p.terminationStatus
}

/// Stay alive long enough to be caught, as real malware would.
func linger(_ seconds: UInt32 = 6) { sleep(seconds) }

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
    try? fm.createDirectory(atPath: "/tmp/deadfall-drill", withIntermediateDirectories: true)
    try? Data("This is a Deadfall drill. Nothing real was taken.".utf8).write(to: URL(fileURLWithPath: "/tmp/deadfall-drill/loot.zip"))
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

default:
    print("usage: deadfall-drill decoy PATH | prompt | dscl | keychain | exfil | persist | ransom | keylog | mine | download | steal | clip [PASTEBOARD] | extension BROWSER-DIR")
    exit(64)
}
