import SwiftUI
import AppKit

/// A program allowed to read decoys or guarded files: an app bundle or one executable, pinned to who signed it.
struct TrustedApp: Codable, Hashable, Identifiable {
    let path: String
    let team: String            // developer team; "" when unsigned or ad-hoc, so only the path is checked
    var id: String { path }
    var name: String { ((path as NSString).lastPathComponent as NSString).deletingPathExtension }
    var pinned: Bool { !team.isEmpty }

    /// Reads the signature now, so trust can't be inherited by different code placed at the same path later.
    static func from(_ path: String) -> TrustedApp? {
        switch signature(of: URL(fileURLWithPath: path)) {
        case .developer(let team): TrustedApp(path: path, team: team)
        case .apple, .adhoc, .unsigned, .selfSigned: TrustedApp(path: path, team: "")
        case .broken: nil
        }
    }

    /// The app bundle a process belongs to, or the executable itself.
    static func owner(of exe: String) -> String {
        guard let r = exe.range(of: ".app/") else { return exe }
        return String(exe[..<r.lowerBound]) + ".app"
    }

    var arg: [String: String] { ["path": path, "team": team] }
}

/// Real secrets only their own app, and Apple's services, may read.
struct GuardedFile: Codable, Hashable, Identifiable {
    let id: String
    let label: String
    var symbol = "lock.doc.fill"
    let root: String                // from home unless absolute; a folder ends in "/"
    var apps: [String] = []         // the apps that own it
    var anySigned = false           // any app with a developer signature may read it too
    var custom = false

    var path: String { root.hasPrefix("/") ? root : Paths.home.path + "/" + root }
    var shown: String { root.hasPrefix("/") ? (root as NSString).abbreviatingWithTildeInPath : "~/" + root }
    /// Built-in guards apply only where the app and its data are actually on this Mac.
    var present: Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: path) && (custom || apps.isEmpty || apps.contains { fm.fileExists(atPath: $0) })
    }
    var allowed: String {
        let names = Array(Set(apps.map { (($0 as NSString).lastPathComponent as NSString).deletingPathExtension })).sorted()
        let who = names.isEmpty ? [] : [names.joined(separator: " or ")]
        return Self.list(who + (anySigned ? ["apps with a developer signature"] : []) + ["Apple's own services"])
    }
    static func list(_ items: [String]) -> String { ListFormatter.localizedString(byJoining: items) }

    static let builtIn: [GuardedFile] = {
        let support = "Library/Application Support/"
        return [
            .init(id: "keychain", label: "login keychain", symbol: "key.horizontal.fill", root: "Library/Keychains/", anySigned: true),
            .init(id: "notes", label: "Apple Notes", symbol: "note.text", root: "Library/Group Containers/group.com.apple.notes/"),
            .init(id: "telegram", label: "Telegram session", symbol: "paperplane.fill", root: support + "Telegram Desktop/",
                  apps: ["/Applications/Telegram.app", "/Applications/Telegram Desktop.app"]),
            .init(id: "telegram-mac", label: "Telegram for Mac data", symbol: "paperplane.circle.fill",
                  root: "Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/", apps: ["/Applications/Telegram.app"]),
            .init(id: "exodus", label: "Exodus wallet", symbol: "bitcoinsign.circle.fill", root: support + "Exodus/", apps: ["/Applications/Exodus.app"]),
            .init(id: "electrum", label: "Electrum wallet", symbol: "bitcoinsign.circle", root: ".electrum/", apps: ["/Applications/Electrum.app"]),
            .init(id: "atomic", label: "Atomic Wallet", symbol: "atom", root: support + "atomic/", apps: ["/Applications/Atomic Wallet.app"]),
            .init(id: "ledger", label: "Ledger Live", symbol: "lock.rectangle.stack.fill", root: support + "Ledger Live/",
                  apps: ["/Applications/Ledger Live.app", "/Applications/Ledger Wallet.app"]),
            .init(id: "trezor", label: "Trezor Suite", symbol: "shield.lefthalf.filled", root: support + "@trezor/", apps: ["/Applications/Trezor Suite.app"]),
            .init(id: "bitcoin", label: "Bitcoin Core wallets", symbol: "bitcoinsign.square.fill", root: support + "Bitcoin/wallets/",
                  apps: ["/Applications/Bitcoin-Qt.app", "/Applications/Bitcoin Core.app"]),
        ]
    }()

    /// What the helper gets. Apps are pinned to the team that signed them when this is applied.
    var arg: [String: Any] {
        let trusted = apps.filter { FileManager.default.fileExists(atPath: $0) }.compactMap(TrustedApp.from)
        return ["label": label, "root": path, "apps": trusted.map(\.arg), "anySigned": anySigned]
    }
}

/// Everything the Tripwire and Guarded files settings change. Saved as one value.
struct Tripwire: Codable, Equatable {
    enum Response: String, Codable, CaseIterable, Identifiable {
        case ask, askThenEnd, alert, end
        var id: String { rawValue }
        var title: String {
            switch self {
            case .ask: "Freeze it and ask me"
            case .askThenEnd: "Freeze it, end it if I don't answer"
            case .alert: "Only alert me"
            case .end: "End it right away"
            }
        }
    }
    enum Alarm: String, Codable { case notification, fullScreen }

    var disabledDecoys: Set<String> = []
    var customDecoys: [Decoy] = []
    var disabledGuards: Set<String> = []
    var customGuards: [GuardedFile] = []
    var guardApps: [String: [TrustedApp]] = [:]     // apps added to a custom guard, pinned when added
    var trusted: [TrustedApp] = []
    var response = Response.ask
    var endAfterMinutes = 10
    var learnUntil: Date?
    var alarm = Alarm.notification
    var canaries: [String: String] = [:]
    /// The alarm sound: nil for Deadfall's own, or the name of one of macOS's (Sosumi, Basso…). Optional so older settings still load.
    var sound: String?
    /// Ask for Touch ID before settings change. Optional so older settings still load.
    var lock: Bool?
    /// Code hashes of downloaded programs you let run past the first-run check. Optional so older settings still load.
    var approved: [String]?

    static var saved: Tripwire {
        UserDefaults.standard.data(forKey: "tripwire").flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) } ?? Tripwire()
    }
    func save() { UserDefaults.standard.set(try? JSONEncoder().encode(self), forKey: "tripwire") }

    /// What root's copy holds: all of it but the sound and the alarm style, which only change how a catch sounds
    /// and so don't need your password to change.
    var rooted: Tripwire { var t = self; t.sound = nil; t.alarm = .notification; return t }

    /// The settings the helper was installed with, from root's copy. nil while protection is off,
    /// so a copy left from before never outranks what you changed since.
    static var inForce: Tripwire? {
        guard FileManager.default.fileExists(atPath: Paths.daemonPlist) else { return nil }
        return (try? Data(contentsOf: Paths.rootSettings)).flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) }
    }

    var guards: [GuardedFile] { GuardedFile.builtIn + customGuards }
    var learning: Bool { (learnUntil ?? .distantPast) > Date() }

    /// The helper's arguments for these settings, after the decoys that were placed.
    func helperArgs(decoys placed: [String]) -> [String] {
        func json(_ o: Any) -> String { String(decoding: (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data(), as: UTF8.self) }
        var a: [String] = []
        for p in placed { a += ["--decoy", p] }
        for g in guards where !disabledGuards.contains(g.id) && g.present {
            var arg = g.arg
            if g.custom { arg["apps"] = (guardApps[g.id] ?? []).map(\.arg) }
            a += ["--guard", json(arg)]
        }
        for t in trusted { a += ["--trust", json(t.arg)] }
        for c in approved ?? [] { a += ["--approve", c] }
        switch response {
        case .ask: break
        case .askThenEnd: a += ["--end-after", String(max(1, endAfterMinutes) * 60)]
        case .alert: a += ["--response", "alert"]
        case .end: a += ["--response", "end"]
        }
        // Kept after it passes, so an expired learning period doesn't ask for another password.
        if let u = learnUntil { a += ["--alert-until", String(Int(u.timeIntervalSince1970))] }
        return a
    }

    /// Canary tokens are real credentials that phone home when used; check one at least looks like what it replaces.
    static func canaryProblem(_ text: String, for d: Decoy) -> String? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch d.content {
        case .aws:
            return t.range(of: #"aws_access_key_id\s*=\s*AKIA[0-9A-Z]{16}"#, options: .regularExpression) != nil
                && t.contains("aws_secret_access_key") ? nil : "Paste the whole AWS credentials file canarytokens.org gives you, from [default] down."
        case .kube:
            return t.contains("apiVersion") && t.contains("clusters:") && t.contains("users:") ? nil : "Paste the whole kubeconfig canarytokens.org gives you."
        default: return "This decoy doesn't take a canary key."
        }
    }
}

// MARK: - The red alert window

private final class AlarmPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    /// The title bar's close button is Decide later. Alarm forgets the window too, or no later catch could get one.
    override func close() {
        super.close()
        Alarm.closed(self)
    }
}

@MainActor
enum Alarm {
    private static var panel: NSPanel?
    /// The catch the open alert is about.
    private(set) static var showing: String?

    private static var playing: NSSound?

    /// macOS's own alert sounds, by name.
    nonisolated static var appleSounds: [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: "/System/Library/Sounds")) ?? [])
            .filter { $0.hasSuffix(".aiff") }.map { String($0.dropLast(5)) }.sorted()
    }

    /// nil is Deadfall's own sound, loaded by URL: NSSound(named:) never finds it, because name lookup skips .caf files.
    nonisolated static func sound(_ name: String?) -> NSSound? {
        guard let name else { return Bundle.main.url(forResource: "Tripped", withExtension: "caf").flatMap { NSSound(contentsOf: $0, byReference: true) } }
        return NSSound(named: name)
    }

    /// The sound's file name, as a notification asks for it.
    nonisolated static func soundFile(_ name: String?) -> String { name.map { "\($0).aiff" } ?? "Tripped.caf" }

    /// At most one alarm sound every `quiet` seconds, however many catches arrive together. Every sound Deadfall makes
    /// for a catch, its own or a notification's, asks here first, so a burst of catches can't turn into a burst of sound.
    static let quiet: TimeInterval = 10
    private static var lastChime = Date.distantPast
    static func mayChime(_ now: Date = Date()) -> Bool {
        guard now.timeIntervalSince(lastChime) >= quiet || now < lastChime else { return false }
        lastChime = now
        return true
    }

    /// Plays the sound chosen in Tripwire settings. Kept until it finishes, or it would stop as soon as it started.
    /// `force` is for you pressing Play in Settings; catches always go through `mayChime`.
    static func playSound(force: Bool = false) {
        guard force || mayChime() else { return }
        playing?.stop()
        playing = sound(Tripwire.saved.sound)
        playing?.play()
    }

    /// A red window in the middle of the screen, above your other windows and on every desktop, until you choose. It never
    /// covers the screen: you can move it, and closing it is Decide later. `preview` shows it without touching any process.
    static func show(_ i: Incident, protection: Protection, preview: Bool = false) {
        dismiss()
        let host = NSHostingController(rootView: AlarmView(incident: i, preview: preview, remembers: protection.asksToRemember(i)) { end in
            dismiss()
            if let end, !preview { Task { await protection.resolve(i, end: end) } }
        })
        host.sizingOptions = .preferredContentSize           // grows when How it happened opens
        let w = AlarmPanel(contentViewController: host)
        w.styleMask = [.titled, .closable, .fullSizeContentView]
        w.titlebarAppearsTransparent = true
        w.titleVisibility = .hidden
        w.title = "Deadfall froze something"
        w.isMovableByWindowBackground = true
        w.level = .floating
        w.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        w.appearance = NSAppearance(named: .aqua)         // the alarm is always the light print
        w.isReleasedWhenClosed = false
        w.center()
        w.makeKeyAndOrderFront(nil)
        NSApp.activate()
        playSound()
        panel = w
        showing = i.id
    }

    static func dismiss() {
        panel?.orderOut(nil)
        panel = nil
        showing = nil
    }

    /// The window was closed by its own button. Only that window: an older one closing late mustn't clear a newer one.
    fileprivate static func closed(_ w: NSPanel) {
        guard panel === w else { return }
        panel = nil
        showing = nil
    }

    static var sample: Incident {
        let exe = "/Users/you/Downloads/Installer.app/Contents/MacOS/Installer"
        return Incident(id: "preview", time: ISO8601DateFormatter().string(from: Date()), severity: "critical", rule: "decoy",
                        title: "Installer took the bait", detail: "It opened your AWS keys decoy, the way infostealers sweep for credentials. It's frozen.",
                        pid: 4242, pgid: 4242, scope: "group", exe: exe, team: "", platform: false, target: Paths.home.path + "/.aws/credentials", action: "frozen",
                        did: "opened a decoy that only something hunting for passwords would look for",
                        chain: [ChainNode(pid: 1, name: "launchd", exe: "/sbin/launchd", signer: "apple"),
                                ChainNode(pid: 4242, name: "Installer", exe: exe, signer: "adhoc", from: "https://downloads.example/Installer.dmg")])
    }
}

private struct AlarmView: View {
    let incident: Incident
    let preview: Bool
    var remembers = false
    let done: (Bool?) -> Void      // true end, false let it continue, nil decide later
    @State private var story = false

    var body: some View {
        // A rust card, always the light print: paper type on rust is 4.9:1 in either mode.
        ZStack {
            Palette.rust
            VStack(spacing: 16) {
                if !story {
                    Image(systemName: "exclamationmark.octagon.fill").font(.system(size: 52)).foregroundStyle(Palette.paper)
                        .offRegister(4, Palette.ink).accessibilityHidden(true)
                        .printIn(0)
                }
                Text(preview ? "This is what a trip looks like." : "Deadfall froze something.")
                    .font(.system(size: 17, weight: .semibold))
                Text(incident.title).font(.display(30)).tracking(-0.5).multilineTextAlignment(.center)
                    .offRegister(3, Palette.ink).accessibilityAddTraits(.isHeader)
                    .printIn(1)
                Text(incident.detail).font(.body).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true).printIn(2)
                if !incident.exe.isEmpty {
                    Text(incident.exe).font(.callout.monospaced()).fontDesign(.monospaced).textSelection(.enabled)
                }
                if story {
                    StoryChain(incident: incident).padding(16)
                        .foregroundStyle(Palette.ink, Palette.slateInk, Palette.slateInk)
                        .panel(seed: 61)
                } else {
                    Button("How it happened") { story = true }.buttonStyle(.outlined)
                }
                HStack(spacing: 14) {
                    Button("End it") { done(true) }.buttonStyle(.inked)
                    Button("Let it continue") { done(false) }.buttonStyle(.outlined)
                    Button("Decide later") { done(nil) }.buttonStyle(.outlined)
                }
                .controlSize(.large)
                .padding(.top, 6)
                .printIn(4)
                Text(preview ? "Preview only. No process was touched."
                     : "It stays paused, using no CPU and sending nothing, until you choose." + (remembers ? " " + Protection.rememberNote : ""))
                    .font(.callout)
            }
            .foregroundStyle(Palette.paper)
            .padding(.horizontal, 36)
            .padding(.vertical, 32)
        }
        .frame(width: 620)
        .ignoresSafeArea()
        .environment(\.colorScheme, .light)
    }
}
