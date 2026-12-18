import SwiftUI

enum Behaviors {
    static let all: [(title: String, detail: String, freezes: Bool)] = [
        ("Decoy touched", "Anything opening the bait files below.", true),
        ("Guarded file read", "Anything but its own app, or a program you trust, reading your keychain, Notes, Telegram session, wallet data or files you guarded.", true),
        ("Browser passwords or cookies read", "Any program other than the browser itself reading Chrome, Firefox, Safari, Brave, Edge, Opera or Vivaldi credential stores.", true),
        ("Fake password prompt", "A script showing a password dialog, the way AMOS and Poseidon capture your login.", true),
        ("Login password tested", "dscl authonly, used to confirm a stolen password works.", true),
        ("Browser encryption key requested", "security find-generic-password asking for a browser's Safe Storage key.", true),
        ("Files collected through Finder", "AppleScript telling Finder to duplicate your documents.", true),
        ("Archive uploaded", "curl sending a packed archive from a temporary folder.", true),
        ("Files being encrypted", "A program rewriting eight or more of your documents, desktop or photo files with random-looking data within 20 seconds: ransomware.", true),
        ("Crypto miner started", "A program launched with a mining pool address or mining settings, or a known miner such as XMRig.", true),
        ("Hidden program in your home folder", "An unsigned, hidden executable starting from ~/, a known backdoor pattern.", true),
        ("New program from a download", "A program from Downloads or a downloaded disk image that names no developer, or that Apple never checked. Ones you let run are remembered.", true),
        ("Script from a disk image", "A shell running a script from a downloaded disk image: the drag-this-into-Terminal trick.", true),
        ("Downloaded script running", "A script fetched with curl or wget, or decoded from base64, going straight into a shell or AppleScript, or a file just fetched being run. Official installers such as Homebrew's are allowed.", true),
        ("Backups deleted", "Anything but you in Terminal deleting Time Machine backups or snapshots, or turning backups off: ransomware's first step.", true),
        ("Download and shell in one command", "A fetch and a shell in one command line that aren't plainly joined.", false),
        ("Unsigned program in a shared folder", "Code with no developer signature running from /tmp or /Users/Shared.", false),
        ("Terminal closed by a script", "Used to hide what a pasted command did.", false),
        ("Gatekeeper turned off", "spctl disabling Apple's app checks.", false),
        ("Gatekeeper warning bypassed", "Opening something macOS warned you about.", false),
        ("New startup item", "Anything registering itself to run at login, with extra weight if unsigned or hidden.", false),
        ("XProtect detection", "Apple's built-in scanner finding malware.", false),
        ("New user account", "A user created behind your back.", false),
        ("Screen sharing started", "Someone attaching to view or control this screen.", false),
        ("Permission given", "An app getting Full Disk Access, Accessibility, Screen Recording, Input Monitoring, the camera, the microphone, Automation or Developer Tools, and who gave it. Something writing macOS's permission records directly.", false),
        ("Startup place changed", "A new login hook, cron or at job, periodic script, login screen, Spotlight or Quick Look plugin, or browser policy, or a line that downloads or hides something added to a shell startup file.", false),
        ("Wallet app changed", "Anything but its installer, its own updater or you in Finder writing inside Ledger Live, Exodus, Trezor Suite or another wallet app.", false),
    ]
}

struct RealtimeView: View {
    @Environment(AppModel.self) private var model
    @State private var confirmingOff = false
    @State private var story: Incident?
    @State private var quarantineProblem: String?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let p = model.protection
        Page(title: title, subtitle: subtitle) {
            HStack(spacing: 10) {
                switch p.state {
                case .off:
                    Button("Turn on real-time protection") { Task { await p.turnOn() } }.buttonStyle(.inked).disabled(Protection.misplaced() != nil)
                case .failed:
                    Button("Restart the helper") { Task { await p.restartHelper() } }.buttonStyle(.inked)
                    Button("Turn off") { confirmingOff = true }.buttonStyle(.outlined)
                default:
                    Button("Turn off") { confirmingOff = true }.buttonStyle(.outlined)
                }
                SettingsLink { Text("Tripwire settings…") }.buttonStyle(.outlined)
                if p.busy { ProgressView().controlSize(.small) }
            }
            .disabled(p.busy)
            if let m = p.message { Text(m).foregroundStyle(Palette.rust) }
            else if p.state == .off, let why = Protection.misplaced() { Text(why).foregroundStyle(Palette.rust) }
            if let w = p.warning { Label(w, systemImage: "exclamationmark.shield.fill").foregroundStyle(Palette.ink) }
            if let warning = model.clipboard.scamWarning {
                HStack {
                    Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(Palette.rust)
                    Button("Dismiss") { model.clipboard.scamWarning = nil }.buttonStyle(.outlined)
                }
            }
            if p.needsApply {
                Ledger {
                    LedgerRow(symbol: "slider.horizontal.3", tone: .ink, title: "Your Tripwire settings changed.",
                              value: "The helper keeps its old settings until you apply them. macOS asks for your password once.") {
                        Button("Apply") { Task { await p.turnOn() } }.buttonStyle(.inked).disabled(p.busy)
                    }
                }
            }

            if p.state == .needsAccess { accessSteps }
            incidents
            downloads
            miners
            clipboard
            decoys
            behaviors
        }
        .sheet(item: $story) { CatchView(incident: $0).environment(model) }
        .confirmationDialog("Turn off real-time protection?", isPresented: $confirmingOff) {
            Button("Turn off and remove decoys", role: .destructive) { Task { await p.turnOff(removeDecoys: true) } }
            Button("Turn off, keep decoys") { Task { await p.turnOff(removeDecoys: false) } }
        } message: {
            Text("Nothing will be frozen until you turn it back on.")
        }
    }

    private var title: String {
        let p = model.protection
        if !p.open.isEmpty { return p.open.count == 1 ? "One process is frozen." : "\(spelled(p.open.count)) processes are frozen." }
        switch p.state {
        case .on: return p.monitorHeadline
        case .needsAccess: return "One step left: Full Disk Access."
        case .starting: return "Starting the helper."
        case .failed: return "The helper stopped."
        case .off: return "Real-time protection is off."
        }
    }

    private var subtitle: String {
        switch model.protection.state {
        case .off: return "A small helper runs as root, reads Apple's Endpoint Security event stream, and freezes any process that takes the bait or acts like an infostealer. You decide what happens next."
        case .needsAccess: return "macOS only lets security tools see file activity once you approve them."
        case .failed(let m): return m
        case .starting: return "Waiting for the helper."
        case .on: return model.protection.monitorMode.detail
        }
    }

    private var accessSteps: some View {
        VStack(alignment: .leading, spacing: 12) {
            Ledger {
                LedgerRow(symbol: "1.circle", tone: .ink, title: "Open Full Disk Access",
                          value: "Deadfall opens the right settings page and shows the helper in Finder.") {
                    Button("Open") { model.protection.openFullDiskAccess() }.buttonStyle(.inked)
                }
                LedgerRow(symbol: "2.circle", tone: .ink, title: "Add local.deadfall.daemon",
                          value: "Drag it from the Finder window into the list, then switch it on.")
                LedgerRow(symbol: "3.circle", tone: .ink, title: "Wait a few seconds",
                          value: "The helper retries every ten seconds and this page updates by itself.")
            }
        }
    }

    @ViewBuilder private var incidents: some View {
        let p = model.protection
        if !p.incidents.isEmpty {
            HStack(alignment: .firstTextBaseline) {
                SectionTitle(text: "What was caught", detail: "Newest first. Ending a process is final; letting it continue resumes it where it paused.")
                Spacer()
                ClearCatchesButton()
            }
            LazyVStack(alignment: .leading, spacing: 0) {
                Rectangle().fill(Palette.ink).frame(height: 2)
                ForEach(Self.listed(p.incidents, open: p.open)) { i in
                    IncidentRow(incident: i, resolution: p.resolutions[i.id], trusted: p.trusts(i),
                                trust: { Task { await p.trust(i) } }, analyze: { model.analyzing = URL(fileURLWithPath: TrustedApp.owner(of: i.exe)); model.selection = .analyze },
                                story: { story = i }, remember: p.asksToRemember(i) ? { Task { await p.remember(i) } } : nil) { end in Task { await p.resolve(i, end: end) } }
                    Rectangle().fill(Palette.rule).frame(height: 1)
                }
                .transition(.asymmetric(insertion: .move(edge: .top).combined(with: .opacity), removal: .opacity))
            }
            .animation(reduceMotion ? nil : .snappy, value: p.incidents.count)       // a new catch slides in on top
        }
    }

    /// The newest 60 catches, then any older one still waiting on you, so its buttons never fall off the list.
    static func listed(_ all: [Incident], open: [Incident], cap: Int = 60) -> [Incident] {
        let shown = all.prefix(cap)
        return Array(shown) + open.filter { o in !shown.contains { $0.id == o.id } }
    }

    @ViewBuilder private var downloads: some View {
        let p = model.protection
        SectionTitle(text: "Download watch", detail: "Files landing in Downloads are fingerprinted and rule-checked within seconds, even while the helper is off.")
        Toggle("Check new downloads automatically", isOn: Binding(get: { p.watchDownloads }, set: { p.watchDownloads = $0 }).locked())
            .toggleStyle(.switch)
        ForEach(p.downloadFindings) { f in
            FindingRow(finding: f, quarantine: {
                // Gone from the list only once it's really in quarantine.
                do { try model.quarantine.add(f); p.downloadFindings.removeAll { $0.id == f.id }; quarantineProblem = nil }
                catch { quarantineProblem = error.localizedDescription }
            }, ignore: {
                SettingsLock.shared.guarded("ignore a finding") {
                    model.scanner.ignore(f)
                    p.downloadFindings.removeAll { $0.id == f.id }
                }
            })
        }
        if let quarantineProblem { Text(quarantineProblem).foregroundStyle(Palette.rust).fixedSize(horizontal: false, vertical: true) }
    }

    @ViewBuilder private var miners: some View {
        let m = model.miners
        SectionTitle(text: "Crypto miners", detail: "Your processes are checked every five seconds, even while the helper is off. One started with mining settings is flagged at once; an unsigned one that keeps your CPU busy for a minute is flagged too.")
        Ledger {
            if m.suspects.isEmpty {
                LedgerRow(symbol: "cpu", tone: .calm, title: "Nothing is mining.", value: "") { EmptyView() }
            }
            ForEach(m.suspects) { s in
                LedgerRow(symbol: "bitcoinsign.circle.fill", tone: .alarm, title: "\(s.name), \(String(format: "%.1f", s.cores)) cores",
                          value: "\(s.reason) \(s.path)") {
                    Button("End it", role: .destructive) { m.end(s) }.buttonStyle(.alarm)
                }
            }
        }
    }

    @ViewBuilder private var clipboard: some View {
        let c = model.clipboard
        SectionTitle(text: "Clipboard", detail: "Clipper malware waits for you to copy a crypto address, then swaps in its own. Deadfall checks the clipboard after it changes and keeps only crypto addresses, and commands copied from a browser or chat that would install something if pasted into Terminal.")
        Toggle("Warn me when I copy a command that would install something if pasted into Terminal", isOn: Binding(get: { c.lureGuard }, set: { c.lureGuard = $0 }).locked())
            .toggleStyle(.switch)
        Ledger {
            if !c.allowed {
                LedgerRow(symbol: "doc.on.clipboard", tone: .ink, title: "Needs your OK to read the clipboard.",
                          value: "macOS asks before an app reads the clipboard. In System Settings, under Paste from Other Apps, set Deadfall to Allow.") {
                    Button("Set up") { c.setUp() }.buttonStyle(.inked)
                }
            } else if c.swaps.isEmpty {
                LedgerRow(symbol: "doc.on.clipboard", tone: .calm, title: "No swapped addresses.", value: "") { EmptyView() }
            }
            ForEach(c.lures) { l in
                LedgerRow(symbol: "terminal.fill", tone: .alarm, title: "Don't paste this into Terminal",
                          value: "You copied it from \(l.app). It's a command that \(l.why)\n\(l.text.prefix(300))") {
                    HStack {
                        Button("Make it harmless") { c.makeHarmless(l.id) }.buttonStyle(.inked)
                        Button("Keep it") { c.keep(l.id) }.buttonStyle(.outlined)
                    }
                }
            }
            ForEach(c.swaps) { s in
                LedgerRow(symbol: "arrow.left.arrow.right", tone: .alarm, title: "A copied \(s.kind) address was swapped",
                          value: (s.copied.map { "You copied \($0)\n" } ?? "It changed too fast to see what you copied.\n") + "It became \(s.replaced). Don't paste it.") {
                    HStack {
                        if s.copied != nil { Button("Put mine back") { c.putBack(s) }.buttonStyle(.inked) }
                        Button("Dismiss") { c.dismiss(s) }.buttonStyle(.outlined)
                    }
                }
            }
        }
    }

    private var decoys: some View {
        let p = model.protection
        return VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "Decoys", detail: "Fake but realistic files in apps you don't use. Nothing legitimate on this Mac opens them, so any reader is suspect. Choose them in Tripwire settings.")
            Ledger {
                ForEach(p.enabledDecoys) { d in
                    let exists = FileManager.default.fileExists(atPath: d.path)
                    LedgerRow(symbol: d.symbol, tone: d.conflicts ? .alarm : (exists ? .ink : .calm), title: d.label,
                              value: d.conflicts ? "That app is installed now, so this decoy could catch it. Remove it."
                                     : d.shown) {
                        if d.conflicts && exists {
                            Button("Remove") { Task { await p.removeDecoy(d) } }.buttonStyle(.outlined).disabled(p.busy)
                        } else {
                            Text(exists ? "Set" : "Not set").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private var behaviors: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(text: "What the helper watches", detail: "Actions follow detection. Some activity may already have happened.")
            Ledger {
                ForEach(Behaviors.all, id: \.title) { b in
                    LedgerRow(symbol: b.freezes ? "snowflake" : "bell.fill", tone: .ink,
                              title: b.title, value: b.detail) {
                        Stamp(model.protection.state != .on ? "Inactive" : b.freezes ? model.protection.monitorMode.label : "Alerts", tone: b.freezes ? .ink : .calm)
                    }
                }
            }
        }
    }
}

struct IncidentRow: View {
    let incident: Incident
    let resolution: String?
    var trusted = false
    var trust: (() -> Void)? = nil
    var analyze: (() -> Void)? = nil
    var story: (() -> Void)? = nil
    /// Set while allowing it would ask for your password: a download the helper doesn't know yet.
    var remember: (() -> Void)? = nil
    let respond: (Bool) -> Void

    /// Rules about reading files, where a false alarm is an app with a good reason; never Apple's tools, which stealers drive.
    private var trustable: Bool {
        ["decoy", "guarded-file", "browser-credentials"].contains(incident.rule) && !incident.exe.isEmpty && !incident.platform
    }

    var body: some View {
        let i = incident
        HStack(alignment: .top, spacing: 12) {
            SeverityMark(severity: i.level).padding(.top, 2)
            VStack(alignment: .leading, spacing: 4) {
                Text(i.title).font(.headline)
                Text(i.detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if !i.exe.isEmpty {
                    Text(i.pid > 0 ? "\(Storyline.shown(i.exe)), process \(i.pid)" : Storyline.shown(i.exe)).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                }
                if !i.target.isEmpty && i.target != i.exe {
                    Text("Touched \(i.target)").font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Text(i.date.relative).font(.caption).foregroundStyle(.tertiary)
            }
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 6) {
                if i.frozen && resolution == nil {
                    Button("End it") { respond(true) }.buttonStyle(.alarm)
                    Button("Let it continue") { respond(false) }.buttonStyle(.outlined)
                    if remember != nil { Text(Protection.rememberNote).font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.trailing).frame(maxWidth: 220, alignment: .trailing) }
                } else {
                    Text(label).foregroundStyle(.secondary)
                    // Ended at once, ended with no answer, or the password was cancelled: it can still be allowed.
                    if let remember {
                        Button("Allow this app") { remember() }.buttonStyle(.outlined)
                            .help("Lets this exact build of \(appName(i.exe)) run without being paused. macOS asks for your password once.")
                    }
                }
                if let story {
                    Button("How it happened") { story() }.buttonStyle(.outlined).help("The programs that led to it, what it was about to do, and how to recover")
                }
                if trustable, let trust {
                    if trusted { Text("Trusted").font(.caption).foregroundStyle(.secondary) }
                    else { Button("Trust this app") { trust() }.buttonStyle(.outlined).help("Lets \(appName(i.exe)) read decoys and guarded files once you apply settings") }
                }
                // Apple's own tools are what stealers drive; looking inside them says nothing about who drove them.
                if let analyze, !i.platform, !i.exe.isEmpty, FileManager.default.fileExists(atPath: TrustedApp.owner(of: i.exe)) {
                    Button("Analyze") { analyze() }.buttonStyle(.outlined).help("Look inside \(appName(i.exe)): who signed it, whether it was changed, what it installed")
                }
            }
        }
        .padding(.vertical, 12)
    }

    private var label: String { incident.status(resolution) }
}

/// Clears the list of catches after asking. Used on Real-time protection and on the tripwire.
struct ClearCatchesButton: View {
    @Environment(AppModel.self) private var model
    @State private var asking = false

    var body: some View {
        let p = model.protection
        Button("Clear all…") { asking = true }
            .buttonStyle(.outlined).disabled(p.incidents.isEmpty || p.busy)
            .alert("Clear all \(p.incidents.count) catches?", isPresented: $asking) {
                Button("Clear all", role: .destructive) { Task { await p.clearCatches() } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("They leave the list and the tripwire. Deadfall keeps a compressed copy in its system folder, and macOS asks for your password so nothing else can wipe them.")
            }
    }
}
