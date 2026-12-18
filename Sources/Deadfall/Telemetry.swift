import CryptoKit
import SwiftUI

/// Threat counts and crash reports, both off until you switch them on in Settings › Privacy. docs/privacy.md is the
/// promise: what goes out is exactly what its builders below make, and the Privacy settings show those same bytes.
/// They go to the collector named by Info.plist's DFCollectorURL; a build without one never sends anything.
@Observable @MainActor
final class Telemetry {
    static let shared = Telemetry()

    enum Kind: String, CaseIterable { case stealer, ransomware, dropper, miner, clipper, spyware, persistence, malware, tamper }

    /// Every catch Deadfall can make, by rule, and the kind it counts as: the helper's rules, then the app's own.
    /// nil: never counted, with the reason beside it. A rule not listed counts as nothing, and the self-test fails on a
    /// helper rule missing here, so a new one can't go uncounted by accident.
    nonisolated static let kinds: [String: Kind?] = [
        "decoy": .stealer, "browser-credentials": .stealer, "guarded-file": .stealer, "fake-password-prompt": .stealer,
        "password-check": .stealer, "browser-key": .stealer, "finder-file-grab": .stealer, "archive-upload": .stealer,
        "wallet-changed": .stealer, "notes-grab": .stealer,
        "ransomware": .ransomware, "backup-wipe": .ransomware,
        "first-run": .dropper, "disk-image-script": .dropper, "loader": .dropper, "hidden-home-binary": .dropper, "script-editor": .dropper,
        "crypto-miner": .miner,
        "tamper": .tamper,
        "xprotect": .malware, "reverse-shell": .malware,
        // Alerts about things you may well have done yourself: a pasted installer, Gatekeeper switched off, a new
        // account, screen sharing, a permission granted.
        "pipe-to-shell": nil, "terminal-killed": nil, "gatekeeper-off": nil, "gatekeeper-override": nil, "unsigned-temp": nil,
        "new-user": nil, "screen-sharing": nil, "permission": nil,
        // A new startup item counts when you remove it through Deadfall ("startup-removed"), not when it appears.
        "persistence": nil, "startup-changed": nil, "backdoor-access": nil, "traffic-hijack": nil,
        // The app's own catches.
        "cage-bait": .stealer, "cage-blocked": .stealer,
        "cage-upload": nil,                         // caged apps phone home harmlessly too; what they reach for counts above
        "clipboard-swap": .clipper, "paste-lure": .clipper,
        "unsigned-listener": .spyware,              // an untrusted program on the keyboard tap or the microphone
        "miner-watch": .miner,
        "startup-removed": .persistence,
        "scan": .malware,
    ]

    /// How the bait was sprung, for the "tripwires" breakdown: the catalog's decoys by id, never by the label or group
    /// shown, which may be translated one day. Your own decoys are "custom" and your guarded files "guarded".
    nonisolated static let tripwires: [String: String] = [
        "arc-logins": "browser", "arc-cookies": "browser", "arc-key": "browser", "yandex-logins": "browser",
        "exodus": "wallet", "electrum": "wallet", "atomic": "wallet", "ledger": "wallet", "trezor": "wallet", "bitcoin": "wallet",
        "aws": "devkey", "ssh": "devkey", "kube": "devkey", "gh": "devkey", "gcloud": "devkey", "cursor-mcp": "devkey", "windsurf-mcp": "devkey",
        "telegram": "messaging",
    ]
    nonisolated static let tripwireKinds: Set = ["browser", "wallet", "devkey", "messaging", "custom", "guarded"]

    /// The tripwire a helper catch sprang, if it was one. `target` is the file it opened.
    nonisolated static func tripwire(_ rule: String, target: String, custom: [Decoy]) -> String? {
        switch rule {
        case "guarded-file": "guarded"
        case "decoy": custom.contains { $0.path == target } ? "custom" : Decoy.catalog.first { $0.path == target }.flatMap { tripwires[$0.id] }
        default: nil
        }
    }

    /// Where reports go. nil (empty or missing): the switches are greyed out and nothing is ever sent.
    let collector: URL?
    var available: Bool { collector != nil }

    var shareCounts: Bool {
        didSet {
            defaults.set(shareCounts, forKey: "shareThreatCounts")
            if !shareCounts { counts = [:]; tripped = [:]; counted = []; defaults.removeObject(forKey: "countedThreats"); installID = nil }    // off: nothing kept, the ID included
            else { Task { await register() } }
        }
    }
    /// Your anonymous ID with the collector: random, handed out by it when sharing goes on, forgotten when it goes off, and
    /// replaced after a year. It lets the collector count each Mac once a day and turn away reports from Macs it never met.
    @ObservationIgnored private(set) var installID: String? {
        didSet { defaults.set(installID, forKey: "collectorID") }
    }
    @ObservationIgnored private var registering = false
    var sendCrashes: Bool {
        didSet { defaults.set(sendCrashes, forKey: "sendCrashReports") }
    }
    /// Caught since the last report, by kind. Only while sharing is on.
    private(set) var counts: [String: Int] {
        didSet { defaults.set(counts, forKey: "threatCounts") }
    }
    /// The tripwires among them, by kind of bait. Every trip counts: they're events, not files.
    private(set) var tripped: [String: Int] {
        didSet { defaults.set(tripped, forKey: "tripwireCounts") }
    }
    /// Crash reports not yet sent or declined, and the one Deadfall is asking about.
    var waiting: [CrashReports.Pending] = []
    var asking: CrashReports.Pending?

    /// What was counted once already, mostly files by SHA-256, so a file found again doesn't count twice.
    @ObservationIgnored private var counted: [String]
    @ObservationIgnored private var tried: String?          // the UTC day counts last went out, or tried to
    @ObservationIgnored private var handled: [String]       // crash report files sent or declined, by name and modified time
    @ObservationIgnored private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard, collector: URL? = Telemetry.configured) {
        self.defaults = defaults
        self.collector = collector
        shareCounts = defaults.bool(forKey: "shareThreatCounts")
        sendCrashes = defaults.bool(forKey: "sendCrashReports")
        counts = defaults.dictionary(forKey: "threatCounts") as? [String: Int] ?? [:]
        tripped = defaults.dictionary(forKey: "tripwireCounts") as? [String: Int] ?? [:]
        counted = defaults.stringArray(forKey: "countedThreats") ?? []
        tried = defaults.string(forKey: "threatCountsSent")
        installID = defaults.string(forKey: "collectorID").flatMap { Self.plainID($0) ? $0 : nil }
        handled = defaults.stringArray(forKey: "crashReportsHandled") ?? []
    }

    nonisolated static var configured: URL? {
        let s = (Bundle.main.object(forInfoDictionaryKey: "DFCollectorURL") as? String ?? "").trimmingCharacters(in: .whitespaces)
        guard let url = URL(string: s), url.scheme == "https" || (url.scheme == "http" && ["localhost", "127.0.0.1"].contains(url.host ?? "")) else { return nil }
        return url
    }
    nonisolated static var version: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "" }
    nonisolated static func plainVersion(_ v: String) -> Bool { v.range(of: #"^\d+\.\d+\.\d+$"#, options: .regularExpression) != nil }
    nonisolated static func plainID(_ id: String) -> Bool { id.range(of: #"^[0-9a-f]{32}$"#, options: .regularExpression) != nil }
    nonisolated static func utcDay(_ date: Date) -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withFullDate]                     // in UTC
        return f.string(from: date)
    }

    // MARK: Threat counts

    /// Counts one catch toward the next report. Only while sharing is on, only high and critical ones, only rules with a
    /// kind, and a `once` key (a file's SHA-256) only the first time it's seen. The key is worked out only when it counts.
    /// `tripwire`: the bait it sprang, from `tripwire(_:target:custom:)`. `from`: the program and file involved, so the
    /// fire drill's fakes never count (see `drill(_:)`).
    func caught(_ rule: String, _ severity: Severity = .high, once key: @autoclosure () -> String? = nil, tripwire: String? = nil, from: String = "") {
        guard shareCounts, available, severity >= .high, let kind = Self.kinds[rule] ?? nil,
              !Self.drill(from), AppModel.current?.drill.quiet != true else { return }
        if let key = key() {
            guard !counted.contains(key) else { return }
            counted = Array((counted + [key]).suffix(5_000))     // Limit: past 5,000 the oldest is forgotten and could count again
            defaults.set(counted, forKey: "countedThreats")
        }
        counts[kind.rawValue, default: 0] += 1
        if let tripwire, Self.tripwireKinds.contains(tripwire) { tripped[tripwire, default: 0] += 1 }
    }

    /// Scan findings are malware, each file once however many scans find it. The EICAR file isn't: it only tests that
    /// an antivirus is listening.
    func found(_ findings: [Finding]) {
        for f in findings where f.sha256 != Self.eicar { if let sha = f.sha256 { caught("scan", f.severity, once: sha, from: f.path) } }
    }

    nonisolated static let eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

    /// The fire drill's program or the files it makes, by name, even when it's run from Terminal. `Drill.quiet` covers the
    /// rest of a drill run from the app.
    nonisolated static func drill(_ s: String) -> Bool { ["deadfall-drill", "Deadfall Drill", "local.deadfall.drill"].contains { s.contains($0) } }

    /// The report that would go out now: nil while sharing is off, nothing was caught or there's no ID yet.
    var countsToSend: Data? { shareCounts && available ? installID.flatMap { Self.countsReport(counts, tripwires: tripped, app: Self.version, id: $0) } : nil }

    /// `{"v":2,"id":…,"app":…,"counts":{…}}`, plus `"tripwires":{…}` when one was sprung, and nothing else: the nine kinds
    /// and six tripwires, each 1 to 50. Tripwires are stealer catches, so past 50 of them in a day, when the capped
    /// numbers no longer add up, the breakdown is left out. nil when there's nothing to say.
    nonisolated static func countsReport(_ counts: [String: Int], tripwires: [String: Int] = [:], app: String, id: String) -> Data? {
        func capped(_ d: [String: Int], _ keys: Set<String>) -> [String: Int] { d.filter { keys.contains($0.key) && $0.value > 0 }.mapValues { min($0, 50) } }
        let c = capped(counts, Set(Kind.allCases.map(\.rawValue)))
        var t = capped(tripwires, tripwireKinds)
        if t.values.reduce(0, +) > c["stealer", default: 0] { t = [:] }
        guard !c.isEmpty, plainVersion(app), plainID(id) else { return nil }
        var report: [String: Any] = ["v": 2, "id": id, "app": app, "counts": c]
        if !t.isEmpty { report["tripwires"] = t }
        return json(report)
    }

    /// Gets an ID from the collector, paying for it with a few seconds of work it checks in microseconds. On a busy day
    /// the collector asks for more; up to `maxBits` (about a minute) is paid, past that the next day's report tries again,
    /// as it does when the request doesn't get through.
    func register(now: Date = .now) async {
        guard shareCounts, available, installID == nil, !registering else { return }
        registering = true
        defer { registering = false }
        let day = Self.utcDay(now)
        var bits = 22
        while true {
            let want = bits
            let work = await Task.detached(priority: .utility) { Self.work(day, bits: want) }.value
            guard let body = Self.json(["v": 1, "day": day, "work": work]), let r = await post("v1/register", body) else { return }
            let answer = (try? JSONSerialization.jsonObject(with: r.data)) as? [String: Any]
            if r.status == 400, let asked = Self.moreWork(answer?["bits"], than: bits), shareCounts { bits = asked; continue }
            guard r.status == 201, let id = answer?["id"] as? String, Self.plainID(id), shareCounts else { return }  // switched off meanwhile: not kept
            installID = id
            return
        }
    }

    /// The work a busy collector asks for, if it's more than was paid and no more than a Mac should spend on it.
    nonisolated static let maxBits = 28
    nonisolated static func moreWork(_ asked: Any?, than paid: Int) -> Int? {
        guard let n = asked as? Int, n > paid, n <= maxBits else { return nil }
        return n
    }

    /// A nonce the collector takes as work: the SHA-256 of "deadfall-register", the day and it, a line each, starts with
    /// `bits` zero bits. About four million tries at 22, from a random start so no two Macs bring the same one.
    nonisolated static func work(_ day: String, bits: Int = 22) -> String {
        var n = UInt64.random(in: 0...(1 << 60))
        while true {
            let w = String(n, radix: 16)
            if zeroBits(SHA256.hash(data: Data("deadfall-register\n\(day)\n\(w)".utf8))) >= bits { return w }
            n += 1
        }
    }

    nonisolated static func zeroBits<D: Sequence>(_ bytes: D) -> Int where D.Element == UInt8 {
        var n = 0
        for b in bytes { if b != 0 { return n + b.leadingZeroBitCount }; n += 8 }
        return n
    }

    /// Sends what was caught: at most once a UTC day, and only with sharing on. Taken or refused for good, it's cleared;
    /// rate-limited, a server error or no answer, it waits for tomorrow. Never retried sooner.
    func sendCounts(now: Date = .now) async {
        let day = Self.utcDay(now)
        guard tried != day, shareCounts, available, counts.values.contains(where: { $0 > 0 }) else { return }
        tried = day
        defaults.set(day, forKey: "threatCountsSent")
        if installID == nil { await register(now: now) }      // made when sharing went on; again if that didn't get through or it expired
        guard let body = countsToSend else { return }
        let sent = (counts, tripped)
        let status = await post("v1/catches", body)?.status
        if status == 403 { installID = nil }                  // a year old, or unknown to the collector: a new one next time, counts kept
        guard Self.settled(status, "threat counts") else { return }
        func left(_ now: [String: Int], _ was: [String: Int]) -> [String: Int] {          // what came in meanwhile stays
            now.reduce(into: [:]) { l, c in if c.value > (was[c.key] ?? 0) { l[c.key] = c.value - (was[c.key] ?? 0) } }
        }
        counts = left(counts, sent.0)
        tripped = left(tripped, sent.1)
    }

    // MARK: Crash reports

    /// Reads which crash reports are waiting. Unreadable report folders are skipped.
    func look() async {
        guard available else { return }
        let except = Set(handled)
        waiting = await Task.detached { CrashReports.waiting(except: except) }.value
    }

    /// At launch: with crash reports on, sends up to five waiting ones; otherwise asks about the newest.
    func launch() async {
        await look()
        if sendCrashes {
            for p in waiting.prefix(5) {
                guard Self.settled(await post("v1/crash", Data(p.json.utf8))?.status, "crash report") else { break }     // the next launch tries again
                settle(p)
            }
        } else {
            asking = waiting.first
        }
    }

    /// Your answer about one crash. A send that doesn't get through leaves it for the next launch.
    func answer(_ p: CrashReports.Pending, send: Bool) async {
        asking = nil
        waiting.removeAll { $0.id == p.id }
        let done = send ? Self.settled(await post("v1/crash", Data(p.json.utf8))?.status, "crash report") : true
        if done { settle(p) }
        asking = waiting.first
    }

    private func settle(_ p: CrashReports.Pending) {
        waiting.removeAll { $0.id == p.id }
        handled = Array((handled + p.keys).suffix(500))
        defaults.set(handled, forKey: "crashReportsHandled")
    }

    // MARK: Sending

    /// No cookies, cache or saved credentials, and no second try. Update checks and the tamper check use it too.
    /// 15 seconds without a byte gives up; an update's package can take longer than that in all.
    nonisolated static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.httpCookieStorage = nil; c.httpShouldSetCookies = false; c.urlCache = nil; c.urlCredentialStorage = nil
        c.timeoutIntervalForRequest = 15; c.timeoutIntervalForResource = 600
        return URLSession(configuration: c)
    }()

    /// A request with fixed headers: URLSession would otherwise send the Darwin version and your languages.
    nonisolated static func request(_ url: URL) -> URLRequest {
        var req = URLRequest(url: url, timeoutInterval: 15)
        for (k, v) in ["User-Agent": "Deadfall/\(version)", "Accept-Language": "*"] { req.setValue(v, forHTTPHeaderField: k) }
        return req
    }

    /// The HTTP status and body, or nil with no answer.
    private func post(_ path: String, _ body: Data) async -> (status: Int, data: Data)? {
        guard let collector else { return nil }
        var req = Self.request(collector.appending(path: path))
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        guard let r = try? await Self.session.data(for: req), let http = r.1 as? HTTPURLResponse else { return nil }
        return (http.statusCode, r.0)
    }

    /// Done with it: taken (2xx), or refused for good (400, 413), which is logged once. Anything else: try later.
    nonisolated static func settled(_ status: Int?, _ what: String) -> Bool {
        guard let s = status else { return false }
        if s == 400 || s == 413 { NSLog("Deadfall: the collector turned down a %@ (HTTP %ld), so it was dropped.", what, s) }
        return (200..<300).contains(s) || s == 400 || s == 413
    }

    /// Indented with sorted keys, so what Settings shows and what's sent are the same bytes, every time.
    nonisolated static func json(_ object: Any) -> Data? { try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]) }
}

// MARK: - Crash reports, cut down

enum CrashReports {
    struct Pending: Identifiable {
        var keys: [String]          // each file holding this same crash, by name and modified time
        let json: String
        let process: String
        let date: Date
        var id: String { keys[0] }
    }

    /// Yours, and root's, where the helper's go. Root's opens only to admin accounts (the _analyticsusers group).
    static let folders = [Paths.home.appending(path: "Library/Logs/DiagnosticReports"), URL(fileURLWithPath: "/Library/Logs/DiagnosticReports")]
    /// Deadfall's installed programs, and the name each is reported under. A copy run from anywhere else, such as a build
    /// folder, is someone working on Deadfall; the fire drill isn't here because it's meant to misbehave.
    static let installed = ["/Applications/Deadfall.app/Contents/MacOS/Deadfall": "Deadfall",
                            "/Applications/Deadfall.app/Contents/Resources/deadfalld": "deadfalld", Paths.daemonBinary: "deadfalld"]
    /// Their code, by image name: installed, the helper runs as local.deadfall.daemon.
    static let names = ["Deadfall": "Deadfall", "deadfalld": "deadfalld", Paths.daemonLabel: "deadfalld"]

    /// Crash reports not sent or declined yet, newest first. The same crash in several files is one report.
    static func waiting(except handled: Set<String>) -> [Pending] {
        var out: [Pending] = []
        for dir in folders {
            let files = (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
            for url in files where url.pathExtension == "ips" && names.keys.contains(where: { url.lastPathComponent.hasPrefix($0 + "-") }) {
                let date = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                let key = "\(url.lastPathComponent) \(Int(date.timeIntervalSince1970))"
                guard !handled.contains(key), let text = try? String(contentsOf: url, encoding: .utf8), let r = report(text) else { continue }
                if let i = out.firstIndex(where: { $0.json == r.json }) { out[i].keys.append(key) }
                else { out.append(Pending(keys: [key], json: r.json, process: r.process, date: date)) }
            }
        }
        return out.sorted { $0.date > $1.date }
    }

    /// A macOS crash report (.ips: a one-line JSON header, then a JSON body) cut down to what docs/privacy.md keeps:
    /// versions, the chip, which program, the kind of crash, and the crashed thread's stack, with Deadfall's own function
    /// names and every other library by name only. User and machine identifiers, paths, times, other threads, registers
    /// and memory never leave this function. nil: not a crash of installed Deadfall's, or nothing in it points into Deadfall.
    static func report(_ ips: String, running: String = Telemetry.version) -> (json: String, process: String)? {
        func object(_ s: Substring) -> [String: Any]? { try? JSONSerialization.jsonObject(with: Data(s.utf8)) as? [String: Any] }
        /// What the collector takes: printable ASCII and no slashes, so no path rides along in a name.
        func clean(_ s: String, _ limit: Int) -> String? {
            !s.isEmpty && s.count <= limit && s.unicodeScalars.allSatisfy { (0x20...0x7E).contains($0.value) && $0 != "/" } ? s : nil
        }
        let parts = ips.split(separator: "\n", maxSplits: 1)
        guard parts.count == 2, let head = object(parts[0]), let body = object(parts[1]), head["bug_type"] as? String == "309",
              let process = installed[body["procPath"] as? String ?? ""],
              let threads = body["threads"] as? [[String: Any]], let n = body["faultingThread"] as? Int, threads.indices.contains(n),
              let arch = ["ARM-64": "arm64", "X86-64": "x86_64"][body["cpuType"] as? String ?? ""],
              let app = [head["app_version"] as? String ?? "", running].first(where: Telemetry.plainVersion) else { return nil }
        let images = (body["usedImages"] as? [[String: Any]] ?? []).map { i in
            let name = i["name"] as? String ?? ""
            return names[name] ?? clean(name, 200) ?? "???"
        }
        let own = Set(names.values)
        let frames = (threads[n]["frames"] as? [[String: Any]] ?? []).prefix(40).map { f -> String in
            let image = (f["imageIndex"] as? Int).flatMap { images.indices.contains($0) ? images[$0] : nil } ?? "???"
            guard own.contains(image), let symbol = f["symbol"] as? String else { return image }
            return clean("\(image) \(symbol) + \(f["symbolLocation"] as? Int ?? 0)", 200) ?? image
        }
        let e = body["exception"] as? [String: Any] ?? [:], type = e["type"] as? String ?? "unknown"
        let train = ((body["osVersion"] as? [String: Any])?["train"] as? String)?.split(separator: " ").last.map(String.init) ?? ""
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let fields: [String: Any] = [
            "v": 1, "app": app, "arch": arch, "process": process, "frames": frames,
            "os": train.range(of: #"^\d+(\.\d+){0,2}$"#, options: .regularExpression) != nil ? train : "\(v.majorVersion).\(v.minorVersion)",
            "exception": clean((e["signal"] as? String).map { "\(type) (\($0))" } ?? type, 120) ?? clean(type, 120) ?? "unknown",
        ]
        guard frames.contains(where: { own.contains(String($0.prefix { $0 != " " })) }),
              let data = Telemetry.json(fields), data.count <= 16_384,
              let json = String(data: data, encoding: .utf8), !json.contains("/") else { return nil }
        return (json, process)
    }
}

// MARK: - Views

/// A report exactly as it would be sent, in the canary sheet's box.
struct SentText: View {
    let text: String
    var height: CGFloat = 220
    init(_ text: String, height: CGFloat = 220) { self.text = text; self.height = height }
    var body: some View {
        ScrollView {
            Text(text).font(.callout.monospaced()).fontDesign(.monospaced).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(height: min(height, CGFloat(text.split(separator: "\n").count) * 17 + 8))
        .padding(8)
        .background(Palette.paperDeep, in: .rect(cornerRadius: 3))
        .overlay { RoundedRectangle(cornerRadius: 3).strokeBorder(Palette.rule, lineWidth: 1) }
    }
}

/// Asked once per crash while Send crash reports is off: the exact report, and Send or Don't send.
struct CrashOffer: View {
    let report: CrashReports.Pending
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text((report.process == "deadfalld" ? "Deadfall's helper crashed " : "Deadfall crashed ") + report.date.relative).font(.display(22))
                .offRegister(1.5).accessibilityAddTraits(.isHeader)
            Text("Sending this report helps fix it. It's all that would leave this Mac: where in Deadfall's code it crashed, the kind of crash, the chip, and the versions of Deadfall and macOS.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SentText(report.json)
            Text("To send these without asking, turn on Send crash reports in Settings › Privacy.").font(.callout).foregroundStyle(.secondary)
            HStack {
                Spacer()
                Button("Don't send", role: .cancel) { Task { await Telemetry.shared.answer(report, send: false) } }.keyboardShortcut(.cancelAction).buttonStyle(.outlined)
                Button("Send") { Task { await Telemetry.shared.answer(report, send: true) } }.keyboardShortcut(.defaultAction).buttonStyle(.inked)
            }
        }
        .padding(24)
        .frame(width: 560)
        .printed()
    }
}
