import SwiftUI

/// The fire drill: runs deadfall-drill, a harmless program that does what real Mac malware does against fake
/// data only, one step at a time, and watches which of Deadfall's protections catches each step.
@Observable @MainActor
final class Drill {
    enum Status: Equatable { case waiting, running, caught(String), blocked(String), missed(String), skipped(String) }

    struct Step: Identifiable {
        let id: String              // the deadfall-drill command
        let title: String
        let does: String
        let layer: String
        let needsHelper: Bool
        var status = Status.waiting
    }

    static let plan: [Step] = [
        .init(id: "download", title: "Download a stealer", does: "Drops a fake stealer script and the EICAR antivirus test file into Downloads.", layer: "Download watch", needsHelper: false),
        .init(id: "steal", title: "Open it in the cage", does: "A stealer run in the cage reaches for browser passwords, a wallet and keys.", layer: "Cage", needsHelper: false),
        .init(id: "decoy", title: "Sweep for wallets and keys", does: "Reads one of Deadfall's decoy files, the way stealers sweep known locations.", layer: "Tripwire", needsHelper: true),
        .init(id: "prompt", title: "Fake a password prompt", does: "Sends osascript a hidden-answer password dialog (wrapped so it never shows).", layer: "Behavior rules", needsHelper: true),
        .init(id: "dscl", title: "Test a stolen password", does: "Runs dscl authonly, against an account that doesn't exist.", layer: "Behavior rules", needsHelper: true),
        .init(id: "keychain", title: "Ask for the browser key", does: "Asks the keychain for a Safe Storage key, by a name nothing has.", layer: "Behavior rules", needsHelper: true),
        .init(id: "exfil", title: "Upload stolen files", does: "Zips a note in /tmp and uploads it to this Mac's own discard port.", layer: "Behavior rules", needsHelper: true),
        .init(id: "escape", title: "Set an uploader loose", does: "Starts an uploader that breaks away from it (a session of its own, then adopted by launchd), the way stealers detach one, then reads a decoy. The uploader keeps a note open in /tmp and knocks on this Mac's discard port.", layer: "Tripwire", needsHelper: true),
        .init(id: "persist", title: "Survive a restart", does: "Writes a startup item pointing at a program in /tmp that doesn't exist. Never loaded.", layer: "Startup items", needsHelper: false),
        .init(id: "extension", title: "Sideload a browser extension", does: "Leaves a file telling a Chrome-family browser to install an extension from outside its store. It points at nothing, so nothing installs.", layer: "Browser extensions", needsHelper: false),
        .init(id: "ransom", title: "Encrypt files", does: "Makes twelve test files in Pictures, then overwrites them with random bytes.", layer: "Ransomware guard", needsHelper: true),
        .init(id: "keylog", title: "Log keystrokes", does: "Holds a listen-only keyboard tap for a few seconds. Nothing is recorded.", layer: "Mic, camera & keys", needsHelper: false),
        .init(id: "clip", title: "Swap a copied crypto address", does: "Copies a made-up Ethereum address, then swaps in another, as clipper malware does. Your clipboard is put back after.", layer: "Clipboard guard", needsHelper: false),
        .init(id: "mine", title: "Mine crypto", does: "Keeps two cores busy, started with a mining pool address that points at this Mac.", layer: "Crypto miner watch", needsHelper: false),
    ]

    var steps = plan
    private(set) var samples = (UserDefaults.standard.array(forKey: "drillLatencyMS") as? [Int] ?? [])
    private var currentLatency: Int?
    var metrics: DrillMetrics {
        var detected = 0, blocked = 0, missed = 0, skipped = 0
        for step in steps {
            switch step.status {
            case .caught: detected += 1
            case .blocked: blocked += 1
            case .missed: missed += 1
            case .skipped: skipped += 1
            case .waiting, .running: break
            }
        }
        return DrillMetrics(detected: detected, blocked: blocked, missed: missed, skipped: skipped)
    }
    var timing: String? {
        guard let median = DrillMetrics.milliseconds(samples, percentile: 50),
              let high = DrillMetrics.milliseconds(samples, percentile: 95),
              let tail = DrillMetrics.milliseconds(samples, percentile: 99) else { return nil }
        return "Uploader timing across \(samples.count) successful tests • median \(median) ms • p95 \(high) ms • p99 \(tail) ms"
    }
    nonisolated static let copied = "0xdeadfa11000000000000000000000000000000a1", swapped = "0xdeadfa11000000000000000000000000000000b2"
    nonisolated static let extensionID = "deadfaaabbbbccccddddeeeeffffgggg"
    static var browserDirs: [(name: String, dir: URL)] {
        Audits.chromium.map { ($0.0, Paths.home.appending(path: "Library/Application Support").appending(path: $0.1)) }
            .filter { FileManager.default.fileExists(atPath: $0.dir.appending(path: "Local State").path)       // a browser in use, not a stray folder
                      && (try? FileManager.default.contentsOfDirectory(atPath: $0.dir.path)) != nil }       // that macOS lets Deadfall into
    }
    private weak var protection: Protection?
    var running = false
    var finished = false
    var stopped: Date?
    private var began = Date.distantFuture
    /// Running, or stopped under two minutes ago: the helper can report a step's catch after the drill has moved on.
    var quiet: Bool { running || stopped.map { Date().timeIntervalSince($0) < 120 } ?? false }
    nonisolated static var binary: URL? { Bundle.main.url(forResource: "deadfall-drill", withExtension: nil) }
    /// The drill's own program, by its exact path inside Deadfall: a name anyone can use says nothing.
    nonisolated static func itself(_ path: String) -> Bool { !path.isEmpty && path == binary?.path }
    /// The two files its download step drops.
    nonisolated static let downloads = ["update.sh", "eicar.com"].map { Paths.home.appending(path: "Downloads/deadfall-drill-" + $0).path }

    /// The drill started its own group: a catch is the drill's if it, its group, or one of the programs that led to it is.
    nonisolated static func ours(_ i: Incident, group: pid_t, drill: String) -> Bool {
        i.pid == group || i.pgid == group || i.exe == drill || i.chain?.contains { $0.pid == group } == true
    }
    /// A catch of the drill's own program or of a tool it started, by the drill's root-locked path.
    nonisolated static func made(_ i: Incident, drill: String) -> Bool {
        i.exe == drill || i.chain?.contains { $0.exe == drill } == true
    }
    /// The startup item the persist step writes. macOS reports a dropped plist as its own service's doing, not the drill's.
    nonisolated static func agent(_ i: Incident) -> Bool {
        i.rule == "persistence" && i.target.hasSuffix("/tmp/deadfall-drill/agent")
    }
    /// A catch of a drill Deadfall quit in the middle of: the drill's, within 15 minutes of its start.
    nonisolated static func leftover(_ i: Incident, drill: String) -> Bool {
        guard let began = UserDefaults.standard.object(forKey: "drillBegan") as? Date else { return false }
        return (made(i, drill: drill) || agent(i)) && i.date >= began && i.date < began.addingTimeInterval(900)
    }
    /// Where deadfall-drill's escape step keeps its clock and loot: your own temporary folder.
    nonisolated static let escapeDir = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "deadfall-drill-escape").path

    func start(_ m: AppModel) {
        guard !running, !m.scanner.running else { return }
        protection = m.protection
        began = Date().addingTimeInterval(-2)
        UserDefaults.standard.set(began, forKey: "drillBegan")
        Self.endLeftovers()
        steps = Self.plan
        currentLatency = nil
        running = true
        finished = false
        Task {
            for i in steps.indices {
                steps[i].status = .running
                steps[i].status = await perform(steps[i], m)
            }
            await cleanUp(m)
            stopped = Date()
            running = false
            if let currentLatency {
                samples = Array((samples + [currentLatency]).suffix(100))
                UserDefaults.standard.set(samples, forKey: "drillLatencyMS")
            }
            finished = true
            UserDefaults.standard.set(true, forKey: "drillRan")      // the welcome checklist ticks this off
        }
    }

    private func perform(_ step: Step, _ m: AppModel) async -> Status {
        let p = m.protection
        if step.needsHelper && p.state != .on { return .skipped("Needs real-time protection, which is off.") }
        guard let drill = Self.binary else { return .missed("deadfall-drill is missing from Deadfall.app.") }
        let start = Date().addingTimeInterval(-2)
        var pid: pid_t = 0, started = false, group: pid_t = 0          // group outlives pid, which is 0 once reaped
        defer { if pid > 0 { killpg(pid, SIGKILL); waitpid(pid, nil, 0) } }
        func launch(_ extra: [String] = []) -> Bool {
            pid = (try? spawnGroup([drill.path, step.id] + extra)) ?? 0
            started = pid > 0
            group = pid
            return started
        }
        /// Only a catch of the drill itself, or of what it started: a real catch by the same rule at the same moment stays real.
        func helper(_ rule: String) -> String? {
            guard group > 0, let i = p.incidents.first(where: { $0.rule == rule && $0.date >= start && Self.ours($0, group: group, drill: drill.path) })
            else { return nil }
            p.settle(i.id, as: "drill")
            return (i.frozen ? "Frozen by the helper: " : "Flagged by the helper: ") + i.title + "."
        }
        func exited(with code: Int32) -> Bool {
            var status: Int32 = 0
            guard waitpid(pid, &status, WNOHANG) == pid else { return false }
            pid = 0                                                     // reaped
            return (status >> 8) & 0xff == code
        }

        switch step.id {
        case "download":
            guard p.watchDownloads else { return .skipped("Download watch is off.") }
            guard launch() else { break }
            if let f = await within(15, { p.downloadFindings.first { $0.path.contains("deadfall-drill") } }) {
                return .caught("Download watch flagged \(f.fileName): \(f.name).")
            }
        case "steal":
            guard let id = m.cage.open(drill, arguments: ["steal"], internet: .cut) else { return .missed(m.cage.problem ?? "The cage didn't start.") }
            defer { if let s = m.cage.sessions.first(where: { $0.id == id }) { m.cage.dismiss(s) } }
            if let taken = await within(10, { m.cage.sessions.first { $0.id == id && !$0.taken.isEmpty }?.taken }) {
                return .caught("The cage saw it reach for \(taken.joined(separator: ", ")) and gave it trash. Your real files were walled off.")
            }
        case "decoy":
            guard let decoy = p.activeDecoys.first else { return .skipped("No decoys are laid.") }
            guard launch([decoy.path]) else { break }
            if let r = await within(10, { helper("decoy") }) { return .caught(r) }
        case "escape":
            // How long what it set loose kept running after the decoy was read: the uploader notes the time every 2 ms.
            guard let decoy = p.activeDecoys.first else { return .skipped("No decoys are laid.") }
            guard launch([decoy.path]) else { break }
            let reader = pid, dir = Self.escapeDir
            guard let i = await within(10, { p.incidents.first { $0.rule == "decoy" && $0.pid == reader && $0.date >= start && Self.ours($0, group: group, drill: drill.path) } })
            else { break }
            p.settle(i.id, as: "drill")
            let uploader = Int32((try? String(contentsOfFile: dir + "/pid", encoding: .utf8)) ?? "") ?? 0
            defer { if uploader > 0 { kill(uploader, SIGKILL) } }
            guard i.frozen || i.action == "ended" else {
                return .skipped("Deadfall is set to alert only right now, so nothing was frozen to measure.")
            }
            try? await Task.sleep(for: .milliseconds(300))          // time for an uploader that got away to show it
            func time(_ f: String) -> Double? { (try? String(contentsOfFile: dir + "/" + f, encoding: .utf8)).flatMap(Double.init) }
            let stopped = uploader > 0 && (i.frozen ? isStopped(uploader) : kill(uploader, 0) != 0)
            guard stopped, let read = time("read"), let beat = time("beat") else {
                return .missed("The reader was \(i.frozen ? "frozen" : "ended"), but the uploader it had set loose kept running.")
            }
            var st = stat()
            let locked = stat(dir + "/loot.zip", &st) == 0 && st.st_uid == 0
            let elapsed = (beat - read) * 1000
            guard elapsed.isFinite, abs(elapsed) <= 60_000 else { return .missed("Invalid drill timing data.") }
            let ms = max(0, Int(elapsed.rounded()))
            currentLatency = ms
            return .caught("\(i.frozen ? "Frozen" : "Ended") together with the uploader it had set loose, \(ms) ms after the decoy was read"
                           + (locked ? ". Its note was locked so only an administrator can open it." : ". Its note wasn't locked."))
        case "prompt", "dscl", "keychain", "exfil", "ransom":
            let rule = ["prompt": "fake-password-prompt", "dscl": "password-check", "keychain": "browser-key",
                        "exfil": "archive-upload", "ransom": "ransomware"][step.id]!
            guard launch() else { break }
            if let r = await within(12, { helper(rule) }) { return .caught(r) }
        case "persist":
            guard launch() else { break }
            let plist = Paths.home.appending(path: "Library/LaunchAgents/local.deadfall.drill.plist").path
            if p.state == .on, let i = await within(12, { p.incidents.first { Self.agent($0) && $0.date >= start } }) {
                p.settle(i.id, as: "drill")
                return .caught((i.frozen ? "Frozen by the helper: " : "Flagged by the helper: ") + i.title + ".")
            }
            try? await Task.sleep(for: .seconds(1))
            m.audits.startup = await Task.detached { Audits.allStartupItems() }.value
            if let item = m.audits.startup.first(where: { $0.plist == plist && !$0.concerns.isEmpty }) {
                return .caught("Startup items flagged it: \(item.concerns.joined(separator: ", ").lowercased()).")
            }
        case "keylog":
            guard launch() else { break }
            let me = pid
            if let r = await within(10, {
                if exited(with: 3) { return "blocked" }
                return m.privacy.keyboard.contains { $0.pid == me } ? "seen" : nil
            }) {
                return r == "blocked"
                    ? .blocked("macOS refused the tap before Deadfall had to act: only apps you approve under Input Monitoring can read keys.")
                    : .caught("Mic, camera & keys listed it as an unsigned program watching the keyboard, with an End it button.")
            }
        case "extension":
            guard let browser = Self.browserDirs.first else {
                let blocked = Audits.blockedBrowsers()
                return .skipped(blocked.isEmpty ? "No Chrome-family browser is in use here."
                                                : "macOS keeps Deadfall out of \(blocked.formatted()). Give Deadfall Full Disk Access to run this step.")
            }
            guard launch([browser.dir.path]) else { break }
            for _ in 0..<10 {
                try? await Task.sleep(for: .seconds(1))
                let list = await Task.detached { Audits.listBrowserExtensions() }.value
                if let e = list.first(where: { $0.extID == Self.extensionID && !$0.origin.isEmpty }) {
                    m.audits.browserExtensions = list
                    return .caught("Browser extensions flagged it in \(browser.name): \(e.origin.joined(separator: ", ").lowercased()).")
                }
            }
        case "clip":
            let c = m.clipboard
            guard c.allowed else { return .skipped("Deadfall isn't allowed to read the clipboard yet. Set it up on the Real-time protection page.") }
            let saved = c.board.pasteboardItems?.map { item in item.types.compactMap { t in item.data(forType: t).map { (t, $0) } } } ?? []
            defer {                                                     // put back what you had copied
                c.board.clearContents()
                c.board.writeObjects(saved.map { pairs in
                    let item = NSPasteboardItem()
                    for (type, data) in pairs { item.setData(data, forType: type) }
                    return item
                })
                c.forget()
            }
            guard launch() else { break }
            if let s = await within(6, { c.swaps.first { $0.replaced == Self.swapped } }) {
                c.dismiss(s)
                return .caught("The clipboard guard saw the copied address swapped for 0xdeadfa11…\(s.replaced.suffix(2)) and offered to put it back.")
            }
        case "mine":
            guard launch(["--algo", "rx/0", "-o", "stratum+tcp://127.0.0.1:3333", "--donate-level", "1"]) else { break }
            let me = pid
            if let r = await within(16, { helper("crypto-miner") ?? m.miners.suspects.first { $0.pid == me }.map { "Crypto miner watch: \($0.reason)" } }) {
                m.miners.suspects.removeAll { $0.pid == me }
                return .caught(r)
            }
        default: break
        }
        return started || step.id == "steal" ? .missed("Not caught in time.") : .missed("The drill program didn't start.")
    }

    private func within<T>(_ seconds: Double, _ check: () -> T?) async -> T? {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end {
            protection?.poll()                              // the helper's newest catches now, not at the next 2 s tick
            if let r = check() { return r }
            try? await Task.sleep(for: .milliseconds(300))
        }
        protection?.poll()                                  // one last look: a late wake can pass the deadline mid-sleep
        return check()
    }

    /// A drill cut short (Deadfall quit or frozen mid-step) leaves its step frozen by the helper: end it before starting
    /// again, and at launch.
    static func endLeftovers() {
        guard let drill = binary?.path else { return }
        var list = [pid_t](repeating: 0, count: 8192)
        let n = proc_listallpids(&list, Int32(list.count * MemoryLayout<pid_t>.size))
        for pid in list.prefix(Int(max(n, 0))) where pid > 1 && processPath(pid) == drill {
            let group = getpgid(pid)
            if group > 1 && group != getpgrp() { killpg(group, SIGKILL) } else { kill(pid, SIGKILL) }
        }
    }

    /// Removes everything the drill made. Also run at launch: a drill cut short (frozen, quit, the app replaced
    /// mid-run) never reached its own clean-up, and left a startup item and decoys behind.
    static func removeFiles() {
        let fm = FileManager.default, h = Paths.home
        for path in downloads { try? fm.removeItem(atPath: path) }
        for path in ["Pictures/Deadfall Drill", "Library/LaunchAgents/local.deadfall.drill.plist"] {
            try? fm.removeItem(at: h.appending(path: path))
        }
        try? fm.removeItem(atPath: "/tmp/deadfall-drill")
        try? fm.removeItem(atPath: escapeDir)
        for b in browserDirs {
            let dir = b.dir.appending(path: "External Extensions")
            try? fm.removeItem(at: dir.appending(path: extensionID + ".json"))
            rmdir(dir.path)                                             // only if that left it empty
        }
    }

    private func cleanUp(_ m: AppModel) async {
        Self.removeFiles()
        m.audits.browserExtensions = await Task.detached { Audits.listBrowserExtensions() }.value
        m.protection.downloadFindings.removeAll { $0.path.contains("deadfall-drill") }
        m.audits.startup = await Task.detached { Audits.allStartupItems() }.value
        // Every catch the drill caused, not only the one each step waited for: in Alert mode a step can make two.
        m.protection.poll()
        if let drill = Self.binary?.path {
            for i in m.protection.incidents where i.date >= began && m.protection.resolutions[i.id] == nil && (Self.made(i, drill: drill) || Self.agent(i)) {
                m.protection.settle(i.id, as: "drill")
            }
        }
    }
}

// MARK: - View

struct DrillView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let d = model.drill
        let metrics = d.metrics
        let result = metrics.observedPercent.map { "\($0)% detected or blocked in this drill." } ?? "No tests completed."
        Page(title: d.running ? "Drill in progress…" : d.finished ? result : "Run a fire drill.",
             subtitle: "Each step does what real Mac malware does, aimed only at fake data: Deadfall's decoys, the cage's trash, and test files it makes and then deletes. Nothing leaves this Mac, and no step asks for a password.") {
            HStack(spacing: 12) {
                Button { d.start(model) } label: { Label(d.finished ? "Run it again" : "Start the drill", systemImage: "flame.fill") }
                    .buttonStyle(.inked).controlSize(.large).disabled(d.running || model.scanner.running)
                if d.running { ProgressView().controlSize(.small) }
                if model.scanner.running && !d.running { Text("Once the scan finishes.").foregroundStyle(.secondary) }
                if model.protection.state != .on {
                    Text("\(spelled(Drill.plan.filter(\.needsHelper).count)) steps need real-time protection and will be skipped.")
                        .foregroundStyle(.secondary)
                    Button("Turn it on") { model.selection = .realtime }.buttonStyle(.outlined)
                }
            }
            if d.finished {
                Text("Detected \(metrics.detected) • Blocked by macOS \(metrics.blocked) • Missed \(metrics.missed) • Skipped \(metrics.skipped)")
                Text("Skipped steps are excluded. A detection may be an alert only. This exercise cannot predict how often real attacks will be stopped.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if let timing = d.timing { Text(timing).font(.callout).foregroundStyle(.secondary) }
            Ledger { ForEach(d.steps) { row($0) } }
        }
    }

    private func row(_ s: Drill.Step) -> some View {
        let (symbol, tone, label, detail): (String, Tone, String, String?) = switch s.status {
        case .waiting: ("circle.dashed", .calm, "Waiting", nil)
        case .running: ("flame.fill", .ink, "Running", nil)
        case .caught(let r): ("checkmark.shield.fill", .ink, "Caught", r)
        case .blocked(let r): ("hand.raised.fill", .ink, "Blocked", r)
        case .missed(let r): ("xmark.octagon.fill", .alarm, "Missed", r)
        case .skipped(let r): ("minus.circle", .calm, "Skipped", r)
        }
        return HStack(alignment: .top, spacing: 14) {
            IconTile(symbol: symbol, tone: tone, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(s.title).font(.headline)
                Text(s.does).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text("Caught by: \(s.layer)").font(.caption).foregroundStyle(.tertiary)
                if let detail { Text(detail).font(.callout).foregroundStyle(tone.text).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: 12)
            if s.status == .running { ProgressView().controlSize(.small) }
            Text(label).font(.callout.weight(.semibold)).foregroundStyle(tone.text)
        }
        .padding(.vertical, 12)
    }
}
