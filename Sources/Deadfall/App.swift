import SwiftUI
import AppKit

@main
struct DeadfallApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model: AppModel

    init() {
        if CommandLine.arguments.contains("--selftest") { exit(SelfTest.run()) }
        if CommandLine.arguments.contains("--bench") { exit(SelfTest.bench()) }
        _model = State(initialValue: AppModel())
    }

    var body: some Scene {
        Window("Deadfall", id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: 960, minHeight: 640)
        }
        .defaultSize(width: 1120, height: 760)

        MenuBarExtra {
            MenuBarPanel().environment(model)
        } label: {
            Image(systemName: model.protection.open.isEmpty ? "scope" : "exclamationmark.triangle.fill")
        }
        .menuBarExtraStyle(.window)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    // Closing the window keeps Deadfall watching from the menu bar.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

enum SidebarItem: String, CaseIterable, Identifiable {
    case overview, scan, realtime, startup, network, hardening, quarantine, database
    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: "Overview"
        case .scan: "Scan"
        case .realtime: "Real-time protection"
        case .startup: "Startup items"
        case .network: "Network exposure"
        case .hardening: "Hardening"
        case .quarantine: "Quarantine"
        case .database: "Threat database"
        }
    }
    var symbol: String {
        switch self {
        case .overview: "shield.lefthalf.filled"
        case .scan: "magnifyingglass"
        case .realtime: "bolt.fill"
        case .startup: "power"
        case .network: "antenna.radiowaves.left.and.right"
        case .hardening: "lock.fill"
        case .quarantine: "archivebox.fill"
        case .database: "books.vertical.fill"
        }
    }
    var hue: Hue {
        switch self {
        case .overview: .shield
        case .scan: .scan
        case .realtime: .bolt
        case .startup: .power
        case .network: .network
        case .hardening: .lock
        case .quarantine: .box
        case .database: .books
        }
    }
}

@Observable @MainActor
final class AppModel {
    var selection: SidebarItem? = .overview
    let db = ThreatDB()
    let scanner = Scanner()
    let protection = Protection()
    let audits = Audits()
    let quarantine = Quarantine()

    init() { Task { await audits.refreshAll() } }

    func badge(_ item: SidebarItem) -> Int {
        switch item {
        case .scan: scanner.findings.filter { $0.severity >= .medium }.count
        case .realtime: protection.open.count + protection.downloadFindings.count
        case .network: audits.listeners.filter(\.exposed).count
        case .hardening: audits.checks.filter { !$0.passing }.count
        case .startup: audits.startup.filter { !$0.concerns.isEmpty }.count
        default: 0
        }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        let item = model.selection ?? .overview
        NavigationSplitView {
            List(SidebarItem.allCases, selection: $model.selection) { item in
                Label {
                    Text(item.title).font(.system(.body, design: .rounded, weight: .medium))
                } icon: {
                    IconTile(symbol: item.symbol, hue: item.hue, size: 24)
                }
                .badge(model.badge(item))
                .tag(item)
                .padding(.vertical, 3)
            }
            .navigationSplitViewColumnWidth(min: 220, ideal: 240)
        } detail: {
            Group {
                switch item {
                case .overview: OverviewView()
                case .scan: ScanView()
                case .realtime: RealtimeView()
                case .startup: StartupView()
                case .network: NetworkView()
                case .hardening: HardeningView()
                case .quarantine: QuarantineView()
                case .database: DatabaseView()
                }
            }
            .background { Backdrop(hue: model.protection.open.isEmpty ? item.hue : .bad).backgroundExtensionEffect() }
        }
        .tint(Palette.violet)
        .preferredColorScheme(.dark)
        .onChange(of: model.protection.open.count) { old, new in
            if new > old { model.selection = .realtime; NSApp.activate() }
        }
    }
}

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let p = model.protection
        let hue: Hue = !p.open.isEmpty ? .bad : p.state == .on ? .good : .warn
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                IconTile(symbol: !p.open.isEmpty ? "exclamationmark.shield.fill" : p.state == .on ? "checkmark.shield.fill" : "shield.slash.fill",
                         hue: hue, size: 40)
                VStack(alignment: .leading, spacing: 2) {
                    Text(p.open.isEmpty ? (p.state == .on ? "Protected" : "Protection off") : "Something took the bait")
                        .font(.display(17))
                    Text(p.open.first?.title ?? (p.state == .on ? "\(p.activeDecoys.count) snares set, nothing touched" : "Scans still work"))
                        .font(.callout).foregroundStyle(p.open.isEmpty ? Color.secondary : Palette.flare).lineLimit(2)
                }
            }
            if model.scanner.running {
                ProgressView(model.scanner.stats.phase).controlSize(.small)
            }
            VStack(spacing: 8) {
                Button { model.scanner.start(.quick); model.selection = .scan; openWindow(id: "main"); NSApp.activate() } label: {
                    Label("Run quick scan", systemImage: "magnifyingglass").frame(maxWidth: .infinity)
                }
                .buttonStyle(.glassProminent).disabled(model.scanner.running)
                HStack(spacing: 8) {
                    Button("Open Deadfall") { openWindow(id: "main"); NSApp.activate() }.frame(maxWidth: .infinity)
                    Button("Quit") { NSApp.terminate(nil) }
                }
                .buttonStyle(.glass)
            }
        }
        .padding(16)
        .frame(width: 290, alignment: .leading)
        .tint(Palette.violet)
        .preferredColorScheme(.dark)
    }
}

// MARK: - Self-test: `Deadfall.app/Contents/MacOS/Deadfall --selftest`, timing: `--bench [quick|full|PATH]`

enum SelfTest {
    static func bench() -> Int32 {
        let arg = CommandLine.arguments.drop { $0 != "--bench" }.dropFirst().first ?? "quick"
        let roots = arg == "full" ? Scanner.Kind.full.roots : arg == "quick" ? Scanner.Kind.quick.roots : [URL(fileURLWithPath: arg)]
        let sem = DispatchSemaphore(value: 0)
        var result: (findings: [Finding], stats: ScanStats)!
        let t = Date()
        Task.detached { result = await Engine.scan(roots, deepApps: arg != "quick", clamAV: false, cancel: Engine.Cancel()) { _ in }; sem.signal() }
        sem.wait()
        let s = result.stats
        print(String(format: "%.2fs", Date().timeIntervalSince(t)),
              "walked \(s.seen), candidates \(s.candidates), hashed \(s.hashed), rule-scanned \(s.scanned), remembered \(s.remembered), cloud-only \(s.cloud), findings \(result.findings.count)",
              "db \(Store.shared.diskSize / 1024) KB for \(Store.shared.fileCount) files")
        for f in result.findings { print("  [\(f.severity.label)] \(f.engine): \(f.name) — \(f.path)") }
        return 0
    }

    static func run() -> Int32 {
        var failures: [String] = []
        func check(_ ok: Bool, _ what: String) { if !ok { failures.append(what) } }

        ThreatDB.installHeuristics()
        let dir = FileManager.default.temporaryDirectory.appending(path: "deadfall-selftest-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let stealer = dir.appending(path: "update.sh"), clean = dir.appending(path: "hello.sh")
        let known = dir.appending(path: "payload.bin"), eicar = dir.appending(path: "eicar.com")
        try? "osascript -e 'display dialog \"macOS needs your password\" default answer \"\" with hidden answer'\n".write(to: stealer, atomically: true, encoding: .utf8)
        try? "echo hello\n".write(to: clean, atomically: true, encoding: .utf8)
        try? Data([0xCF, 0xFA, 0xED, 0xFE] + Array("deadfall-selftest-\(UUID())".utf8)).write(to: known)
        chmod(known.path, 0o755)
        try? Data(#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#.utf8).write(to: eicar)
        if let h = sha256(of: known) { Store.shared.addHashes([(h, "SelfTest.Known")], source: "SelfTest") }
        defer { Store.shared.deleteHashes(source: "SelfTest"); Store.shared.forgetTree(dir.path) }

        let sem = DispatchSemaphore(value: 0)
        var first: [Finding] = [], second = ScanStats(), vt: VirusTotal.Report?
        let fakeSha = String(repeating: "ab", count: 32)
        Store.shared.saveVT(Data(hex: fakeSha)!, flagged: 3, total: 70, detail: #"[["Bitdefender","Trojan.Test"]]"#)
        defer { Store.shared.exec("DELETE FROM vt WHERE sha=X'\(fakeSha)'") }
        Task.detached {
            first = await Engine.scan([dir], deepApps: true, clamAV: false, cancel: Engine.Cancel()) { _ in }.findings
            second = await Engine.scan([dir], deepApps: true, clamAV: false, cancel: Engine.Cancel()) { _ in }.stats
            vt = try? await VirusTotal.lookup(fakeSha)
            sem.signal()
        }
        sem.wait()
        let byFile = Dictionary(grouping: first, by: \.fileName)
        check(byFile["update.sh"]?.contains { $0.name.contains("FakePasswordPrompt") } == true, "heuristic rule flags fake password prompt")
        check(byFile["payload.bin"]?.contains { $0.engine == "SelfTest" && $0.severity == .critical } == true, "hash database match")
        check(byFile["eicar.com"]?.isEmpty == false, "EICAR test file detected")
        check(byFile["hello.sh"] == nil, "clean script not flagged")
        let ruleHits = Set(first.filter { $0.engine.contains("Deadfall") || $0.engine.contains("YARA") || $0.engine.contains("XProtect") }.map(\.path)).count
        check(second.hashed == 0 && second.scanned == ruleHits,
              "rescan re-reads only flagged files (hashed \(second.hashed), scanned \(second.scanned) of \(ruleHits) flagged)")
        check(second.remembered >= 3, "rescan remembers every file")
        check(vt?.flagged == 3 && vt?.verdicts.first?.result == "Trojan.Test", "VirusTotal answer served from cache, no API call")
        check(Engine.classify("photo.jpg", size: 10, mode: 0o644, inLaunchFolder: false) == .no, "images are not inspected")
        check(Engine.classify("run.command", size: 10, mode: 0o644, inLaunchFolder: false) == .yes, "scripts are inspected")
        check(Engine.classify("tool", size: 10, mode: 0o755, inLaunchFolder: false) == .magic, "extensionless executables get a magic check")
        check(Engine.classify("notes", size: 10, mode: 0o644, inLaunchFolder: false) == .no, "extensionless data files are skipped")

        if failures.isEmpty { print("Deadfall selftest: all checks passed (\(first.count) findings in fixtures)") }
        for f in failures { print("FAIL: \(f)") }
        return failures.isEmpty ? 0 : 1
    }
}
