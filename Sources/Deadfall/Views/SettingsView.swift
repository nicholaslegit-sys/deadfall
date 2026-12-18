import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct SettingsView: View {
    var body: some View {
        let locked = SettingsLock.shared.locked
        VStack(spacing: 0) {
            LockBar()
            TabView {
                Tab("Tripwire", systemImage: "scope") { TripwireSettings().disabled(locked) }
                Tab("Guarded files", systemImage: "lock.doc.fill") { GuardedSettings().disabled(locked) }
                Tab("Apps", systemImage: "square.grid.2x2") { AppsSettings().disabled(locked) }
                Tab("General", systemImage: "gearshape") { GeneralSettings(locked: locked) }
                Tab("Privacy", systemImage: "hand.raised.fill") { PrivacySettings().disabled(locked) }
                Tab("About", systemImage: "info.circle") { AboutSettings() }
            }
            .scrollContentBackground(.hidden)
        }
        .frame(width: 660, height: 700)
        .printed()
    }
}

extension Binding {
    /// The same setting, asking for Touch ID before it changes while settings are locked.
    @MainActor func locked(_ reason: String = "change its settings") -> Binding {
        Binding(get: { wrappedValue }, set: { v in
            let lock = SettingsLock.shared
            if lock.locked { lock.guarded(reason) { wrappedValue = v } } else { wrappedValue = v; lock.touch() }
        })
    }
}

/// The settings lock: its switch, and while it's closed, the button that opens it.
private struct LockBar: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        let p = model.protection
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Toggle("Ask for Touch ID to change settings", isOn: Binding(get: { p.lock.on }, set: { v in Task { await p.setLock(v) } }))
                    .toggleStyle(.switch)
                Spacer()
                if p.lock.locked {
                    Text("Settings are locked.").foregroundStyle(.secondary)
                    Button("Unlock", systemImage: "lock.fill") { Task { _ = await p.lock.unlock("change its settings") } }.buttonStyle(.inked)
                } else if p.lock.on {
                    Button("Lock", systemImage: "lock.open.fill") { p.lock.relock() }.buttonStyle(.outlined)
                }
            }
            Text("Settings, trusting an app, letting a frozen program continue, turning protection off and quitting Deadfall ask for your fingerprint first.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 20).padding(.top, 14).padding(.bottom, 4)
    }
}

/// Settings reach the root helper only when it's reinstalled, which takes the admin password.
private struct ApplyBanner: View {
    @Environment(AppModel.self) private var model
    var body: some View {
        let p = model.protection
        if p.needsApply {
            Section {
                HStack(spacing: 12) {
                    Image(systemName: "slider.horizontal.3").foregroundStyle(Palette.ink).font(.title2)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Changes take effect when you apply them.").font(.headline)
                        Text("macOS asks for your password once.").foregroundStyle(.secondary)
                    }
                    Spacer()
                    if p.busy { ProgressView().controlSize(.small) }
                    Button("Apply") { Task { await p.turnOn() } }.buttonStyle(.inked).disabled(p.busy)
                }
                if let m = p.message { Text(m).foregroundStyle(Palette.rust) }
            }
        } else if p.state == .off {
            Section {
                Label("These take effect when you turn on real-time protection.", systemImage: "info.circle").foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: - Tripwire

private struct TripwireSettings: View {
    @Environment(AppModel.self) private var model
    @State private var canaryFor: Decoy?
    @State private var problem: String?

    var body: some View {
        @Bindable var p = model.protection
        let t = p.tripwire
        Form {
            ApplyBanner()

            Section {
                #if DEADFALL_ES
                Toggle("Deny unapproved opens of my custom guarded files", isOn: Binding(
                    get: { p.tripwire.preventCustomReads == true }, set: { p.tripwire.preventCustomReads = $0 }).locked())
                Text("Experimental. Applies to your own regular files and non-platform programs running as you. Excludes folders, learning and alert-only modes. An approved helper is required. Apply to change.")
                    .font(.callout).foregroundStyle(.secondary)
                #endif
                Picker("When something trips", selection: $p.tripwire.response) {
                    ForEach(Tripwire.Response.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.radioGroup)
                if t.response == .askThenEnd {
                    Stepper("End it after \(t.endAfterMinutes) minute\(t.endAfterMinutes == 1 ? "" : "s") with no answer",
                            value: $p.tripwire.endAfterMinutes, in: 1...240)
                }
                HStack {
                    Picker("Sound", selection: $p.tripwire.sound) {
                        Text("Deadfall").tag(String?.none)
                        Divider()
                        ForEach(Alarm.appleSounds, id: \.self) { Text($0).tag(String?.some($0)) }
                    }
                    .onChange(of: t.sound) { Alarm.playSound(force: true) }
                    Button("Play sound", systemImage: "speaker.wave.2.fill") { Alarm.playSound(force: true) }.labelStyle(.iconOnly)
                        .help("The sound Deadfall plays when it catches something")
                }
                Button("Preview the alert") { notify(Alarm.sample.title, "A preview: this is how a catch looks.", caught: true, critical: true) }
                Text(criticalAlertsAllowed ? "Catches come as notifications. Critical ones, like something taking the bait, break through Focus and mute."
                     : "Catches come as notifications, marked Critical when they are. Focus can hold them back; they wait in Deadfall either way.")
                    .font(.caption).foregroundStyle(.secondary)
            } footer: {
                Text(t.response == .alert ? "Nothing is frozen. You get an alert and decide yourself."
                     : t.response == .end ? "Ends the process and everything it started, without asking. Strongest, but a false alarm closes an app."
                     : "Frozen processes stay paused, using no CPU and sending nothing, until you choose.")
                    .foregroundStyle(.secondary)
            }

            Section("Learning mode") {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        if t.learning, let u = t.learnUntil {
                            Text("Learning until \(u.formatted(date: .abbreviated, time: .shortened)).").font(.headline)
                            Text("Deadfall alerts but freezes nothing. Each alert from an app you know offers Trust this app.").foregroundStyle(.secondary)
                        } else {
                            Text("Alert only, for a day.").font(.headline)
                            Text("Finds the apps on this Mac that read these files for a good reason, such as a backup tool, before anything gets frozen.").foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if t.learning {
                        Button("Stop learning") { p.tripwire.learnUntil = nil }
                    } else {
                        Button("Learn for 24 hours") { p.tripwire.learnUntil = Date().addingTimeInterval(86_400) }
                    }
                }
            }

            DecoyProfileView(protection: p)
            decoys(p)
            trusted(p)
            allowed(p)
        }
        .formStyle(.grouped)
        .sheet(item: $canaryFor) { d in CanarySheet(decoy: d) }
        .alert("Couldn't add that", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
            Button("OK") {}
        } message: { Text(problem ?? "") }
    }

    @ViewBuilder private func decoys(_ p: Protection) -> some View {
        let groups = ["Browsers", "Wallets", "Developer keys", "Messaging", "Your bait"]
        ForEach(groups, id: \.self) { group in
            let items = p.decoys.filter { $0.group == group }
            if !items.isEmpty {
                Section {
                    ForEach(items) { d in decoyRow(d, p) }
                } header: {
                    if group == groups[0] {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Decoys").font(.display(19, .bold))
                            Text("Each belongs to \(Persona.current.name), a made-up person unique to this Mac, so stealers can't recognize Deadfall's bait by its contents.")
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                .padding(.bottom, 6)
                            Text(group)
                        }
                    } else {
                        Text(group)
                    }
                }
            }
        }
        Section {
            Menu("Add your own bait…") {
                ForEach(Bait.all, id: \.title) { b in Button(b.title) { add(b, p) } }
            }
            .fixedSize()
        } footer: {
            Text("Put it where you'd keep such a file but never open it yourself. A folder a cloud drive syncs works once you trust that drive's app.")
                .foregroundStyle(.secondary)
        }
    }

    private func decoyRow(_ d: Decoy, _ p: Protection) -> some View {
        let fm = FileManager.default
        let on = Binding(get: { !p.tripwire.disabledDecoys.contains(d.id) && !d.conflicts },
                         set: { if $0 { p.tripwire.disabledDecoys.remove(d.id) } else { p.tripwire.disabledDecoys.insert(d.id) } })
        let status = d.conflicts ? "Its app is on this Mac, so this decoy stays off."
            : (fm.fileExists(atPath: d.path) && !d.ours) ? "A real file is there, so Deadfall leaves it alone."
            : d.ours ? (p.tripwire.canaries[d.id] != nil ? "Set, with your canary key" : "Set")
            : "Placed when protection is on"
        return HStack(spacing: 12) {
            Image(systemName: d.symbol).frame(width: 22).foregroundStyle(d.conflicts ? Palette.slateInk : Palette.ink)
            VStack(alignment: .leading, spacing: 2) {
                Text(d.label)
                Text(d.shown).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                Text(status).font(.caption).foregroundStyle(.tertiary)
            }
            Spacer()
            if d.takesCanary && !d.conflicts {
                Button(p.tripwire.canaries[d.id] == nil ? "Canary key…" : "Edit canary…") { canaryFor = d }.controlSize(.small)
            }
            if d.group == "Your bait" {
                Button("Remove") { Task { await p.removeDecoy(d) } }
                    .controlSize(.small).disabled(p.busy)
            } else {
                Toggle("", isOn: on).labelsHidden().toggleStyle(.switch).controlSize(.small).disabled(d.conflicts)
            }
        }
    }

    private func add(_ b: Bait, _ p: Protection) {
        let panel = NSSavePanel()
        panel.title = "Where should the bait go?"
        panel.nameFieldStringValue = b.name
        panel.directoryURL = Paths.home.appending(path: "Documents")
        panel.showsHiddenFiles = true
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard !FileManager.default.fileExists(atPath: url.path) else {
            problem = "Something is already at \(url.lastPathComponent). Deadfall never replaces a real file with bait."
            return
        }
        let d = Decoy(id: "custom-" + UUID().uuidString, label: b.title + ": " + url.lastPathComponent, symbol: b.symbol,
                      group: "Your bait", relativePath: url.path, content: b.content)
        if d.create() { p.tripwire.customDecoys.append(d) } else { problem = "Deadfall couldn't write to that folder." }
    }

    /// Downloads you let run past the first-run check, by the catch that paused them.
    @ViewBuilder private func allowed(_ p: Protection) -> some View {
        if let approved = p.tripwire.approved, !approved.isEmpty {
            Section {
                ForEach(approved, id: \.self) { c in
                    let caught = p.incidents.first { $0.cdhash == c }
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(caught.map { appName($0.exe) } ?? "A program no longer in the list of catches")
                            Text(caught?.exe ?? "Code hash \(c.prefix(12))…").font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                        Spacer()
                        Button("Remove") { p.tripwire.approved?.removeAll { $0 == c } }.controlSize(.small)
                    }
                }
            } header: {
                Text("Downloads you let run")
            } footer: {
                Text("Each is that exact build. An update is a new build, so Deadfall asks again. Removed, it's paused again the next time it opens.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func trusted(_ p: Protection) -> some View {
        Section {
            if p.tripwire.trusted.isEmpty {
                Text("None yet. Backup and sync tools that copy your whole home folder belong here.").foregroundStyle(.secondary)
            }
            ForEach(p.tripwire.trusted) { a in
                AppRow(app: a) { p.tripwire.trusted.removeAll { $0 == a } }
            }
            Button("Add an app…") {
                // Trust lets an app read your decoys and guarded files: it asks for you every time, as trusting from a catch does.
                if let a = pickApp() {
                    if TrustedApp.runsScripts(a.path) { problem = Protection.runsScriptsNote(a.name) }
                    else if !p.tripwire.trusted.contains(a) { Task { if await p.lock.unlock("trust \(a.name)", always: true) { p.tripwire.trusted.append(a) } } }
                } else if pickedBroken { problem = "That app's signature is broken, so Deadfall can't tell it apart from a tampered copy." }
            }
        } header: {
            Text("Trusted apps")
        } footer: {
            Text("They may read decoys, browser passwords and guarded files. Trust is tied to the developer who signed the app, so a different program at the same place isn't trusted.")
                .foregroundStyle(.secondary)
        }
    }
}

/// Templates for bait you place yourself.
private struct Bait {
    let title: String, name: String, symbol: String, content: Decoy.Content
    static let all = [
        Bait(title: "Passwords note", name: "Passwords.txt", symbol: "note.text", content: .secrets),
        Bait(title: "Wallet recovery file", name: "wallet backup.json", symbol: "bitcoinsign.circle", content: .electrum),
        Bait(title: "SSH private key", name: "id_ed25519_backup", symbol: "terminal.fill", content: .ssh),
        Bait(title: "AWS keys", name: "aws-credentials-old", symbol: "cloud.fill", content: .aws),
        Bait(title: "Kubernetes config", name: "kubeconfig-prod", symbol: "helm", content: .kube),
    ]
}

@MainActor private var pickedBroken = false

/// Picks an app or a program and pins it to its signer. nil when cancelled or the signature is broken.
@MainActor private func pickApp() -> TrustedApp? {
    pickedBroken = false
    let panel = NSOpenPanel()
    panel.title = "Choose an app or program"
    panel.allowedContentTypes = [.application, .unixExecutable]
    panel.directoryURL = URL(fileURLWithPath: "/Applications")
    panel.treatsFilePackagesAsDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return nil }
    guard let a = TrustedApp.from(url.path) else { pickedBroken = true; return nil }
    return a
}

private struct AppRow: View {
    let app: TrustedApp
    let remove: () -> Void
    var body: some View {
        HStack(spacing: 12) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: app.path)).resizable().frame(width: 24, height: 24)
            VStack(alignment: .leading, spacing: 2) {
                Text(app.name)
                Text(app.pinned ? "Signed by developer \(app.team)"
                     : app.hashed ? "No developer signature: trusted as it is now, so an update needs trusting again"
                     : "No developer signature: trusted by its location only")
                    .font(.caption).foregroundStyle(app.pinned || app.hashed ? Color.secondary : Palette.ink)
            }
            Spacer()
            Button("Remove", action: remove).controlSize(.small)
        }
    }
}

private struct CanarySheet: View {
    let decoy: Decoy
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    var body: some View {
        let p = model.protection
        let problem = text.isEmpty ? nil : Tripwire.canaryProblem(text, for: decoy)
        VStack(alignment: .leading, spacing: 12) {
            Text("Canary key for \(decoy.label)").font(.display(22)).offRegister(1.5).accessibilityAddTraits(.isHeader)
            Text("A canary key is a real-looking credential that does nothing except tell you when someone tries it. If a stealer takes your decoy and uses the key, you get an email, even if it slipped past Deadfall.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Link("Make a free one at canarytokens.org", destination: URL(string: "https://canarytokens.org/generate")!)
            Text("Choose \(decoy.content == .aws ? "AWS API key" : "Kubeconfig"), then paste what it gives you here.").font(.callout).foregroundStyle(.secondary)
            TextEditor(text: $text)
                .font(.callout.monospaced()).fontDesign(.monospaced)
                .frame(height: 180)
                .scrollContentBackground(.hidden)
                .padding(6)
                .background(Palette.paperDeep, in: .rect(cornerRadius: 3))
                .overlay { RoundedRectangle(cornerRadius: 3).strokeBorder(Palette.rule, lineWidth: 1) }
            if let problem { Text(problem).font(.callout).foregroundStyle(Palette.rust) }
            HStack {
                if p.tripwire.canaries[decoy.id] != nil {
                    Button("Use fake keys again") { save(nil) }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") { save(text) }.keyboardShortcut(.defaultAction).buttonStyle(.inked)
                    .disabled(text.isEmpty || problem != nil)
            }
        }
        .padding(24)
        .frame(width: 560)
        .printed()
        .onAppear { text = p.tripwire.canaries[decoy.id] ?? "" }
    }

    /// The decoy is rewritten beside itself and renamed into place, so the helper doesn't see Deadfall open it.
    private func save(_ key: String?) {
        model.protection.tripwire.canaries[decoy.id] = key.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) + "\n" }
        if decoy.ours { decoy.create(replacing: true) }
        dismiss()
    }
}

// MARK: - Guarded files

private struct GuardedSettings: View {
    @Environment(AppModel.self) private var model
    @State private var problem: String?

    var body: some View {
        let p = model.protection
        Form {
            ApplyBanner()
            Section {
                ForEach(GuardedFile.builtIn) { g in row(g, p) }
            } header: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Guarded files").font(.display(19, .bold))
                    Text("Your real secrets. Only the app they belong to, and Apple's own services, may open them; anything else is frozen. Apple's copy and script tools, such as cp, osascript, curl and python, count as outsiders, because stealers use them.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(.bottom, 6)
            }
            Section("Yours") {
                ForEach(p.tripwire.customGuards) { g in row(g, p) }
                Button("Guard a file or folder…") { addGuard(p) }
            }
        }
        .formStyle(.grouped)
        .alert("Couldn't add that", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
            Button("OK") {}
        } message: { Text(problem ?? "") }
    }

    private func row(_ g: GuardedFile, _ p: Protection) -> some View {
        let present = g.present
        let on = Binding(get: { !p.tripwire.disabledGuards.contains(g.id) && present },
                         set: { if $0 { p.tripwire.disabledGuards.remove(g.id) } else { p.tripwire.disabledGuards.insert(g.id) } })
        let apps = p.tripwire.guardApps[g.id] ?? []
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 12) {
                Image(systemName: g.symbol).frame(width: 22).foregroundStyle(present ? Palette.ink : Palette.slateInk)
                VStack(alignment: .leading, spacing: 2) {
                    Text(g.label.prefix(1).uppercased() + g.label.dropFirst())
                    Text(g.shown).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Text(!present ? "Not on this Mac" : "Only " + (g.custom ? GuardedFile.list(apps.map(\.name) + ["Apple's own services"]) : g.allowed) + " may read it")
                        .font(.caption).foregroundStyle(.tertiary)
                }
                Spacer()
                if g.custom {
                    Button("Allow an app…") {
                        guard let a = pickApp() else {
                            if pickedBroken { problem = "That app's signature is broken, so Deadfall can't tell it apart from a tampered copy." }
                            return
                        }
                        if !apps.contains(a) { p.tripwire.guardApps[g.id, default: []].append(a) }
                    }
                    .controlSize(.small)
                    Button("Remove") {
                        p.tripwire.customGuards.removeAll { $0.id == g.id }
                        p.tripwire.guardApps[g.id] = nil
                    }
                    .controlSize(.small)
                } else {
                    Toggle("", isOn: on).labelsHidden().toggleStyle(.switch).controlSize(.small).disabled(!present)
                }
            }
            ForEach(apps) { a in
                AppRow(app: a) { p.tripwire.guardApps[g.id]?.removeAll { $0 == a } }.padding(.leading, 34)
            }
        }
    }

    private func addGuard(_ p: Protection) {
        let panel = NSOpenPanel()
        panel.title = "Choose a file or folder to guard"
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.showsHiddenFiles = true
        panel.directoryURL = Paths.home
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let dir = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
        let root = url.standardizedFileURL.path + (dir ? "/" : "")
        let home = Paths.home.path + "/"
        guard root.hasPrefix(home), root != home else {
            problem = "Choose something inside your home folder, other than the whole folder: guarding everything would freeze your own apps."
            return
        }
        guard !p.tripwire.guards.contains(where: { $0.path == root }) else { return }
        p.tripwire.customGuards.append(GuardedFile(id: "custom-" + UUID().uuidString, label: url.lastPathComponent,
                                                  symbol: dir ? "folder.fill" : "doc.fill", root: root, custom: true))
    }
}

// MARK: - General

private struct GeneralSettings: View {
    let locked: Bool
    @Environment(AppModel.self) private var model
    @AppStorage(Look.key) private var look = Look.system
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        @Bindable var s = model.scanner
        @Bindable var pv = model.privacy
        let p = model.protection
        Form {
            Section {
                Picker("Appearance", selection: $look) {
                    ForEach(Look.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .onChange(of: look) { _, new in Look.apply(new) }
                LabeledContent("Theme") {
                    HStack {
                        Text(ThemeState.shared.theme.name)
                        Button("Choose a theme…") { openWindow(id: "themes") }.buttonStyle(.outlined)
                    }
                }
            } footer: {
                Text("Every theme has a light and a dark print; System follows your Mac.").foregroundStyle(.secondary)
            }
            Section("Scanning") {
                Toggle("Quick scan and update threat intel every day", isOn: Binding(
                    get: { model.dailyScan && model.dailyUpdate }, set: { model.dailyScan = $0; model.dailyUpdate = $0 }))
                Toggle("Include ClamAV in scans", isOn: $s.includeClamAV)
                Toggle("Check new downloads automatically", isOn: Binding(get: { p.watchDownloads }, set: { p.watchDownloads = $0 }))
            }
            .disabled(locked)
            Section("Alerts") {
                Toggle("Alert me when something starts using the mic or camera, or an unsigned program watches the keyboard", isOn: $pv.alerts)
                Toggle("Warn me when I copy a command that would install something if pasted into Terminal",
                       isOn: Binding(get: { model.clipboard.lureGuard }, set: { model.clipboard.lureGuard = $0 }))
            }
            .disabled(locked)
            Section {
                Toggle("Open Deadfall at login", isOn: Binding(get: { model.openAtLogin }, set: { v in Task { await model.setOpenAtLogin(v) } }))
            } footer: {
                Text("So daily scans and mic and camera alerts keep running after a restart.").foregroundStyle(.secondary)
            }
            .disabled(locked)
        }
        .formStyle(.grouped)
    }
}

// MARK: - Privacy

/// The only two things Deadfall sends about itself, both off until you switch them on. docs/privacy.md says the rest.
private struct PrivacySettings: View {
    var body: some View {
        @Bindable var t = Telemetry.shared
        Form {
            if !t.available {
                Section {
                    Label("This copy of Deadfall has nowhere to send them, so both stay off.", systemImage: "info.circle").foregroundStyle(.secondary)
                }
            }
            Section {
                Toggle("Share threat counts", isOn: $t.shareCounts).disabled(!t.available)
                DisclosureGroup("Show exactly what's sent") {
                    if let now = t.countsToSend {
                        SentText(String(decoding: now, as: UTF8.self))
                    } else {
                        Text("Nothing now. On a day Deadfall catches something, it sends this, with its own numbers:").font(.caption).foregroundStyle(.secondary)
                        SentText(String(decoding: Telemetry.countsReport(["stealer": 2, "malware": 1], tripwires: ["wallet": 1, "browser": 1], app: Telemetry.version, id: t.installID ?? "3f9c0e1a7b2d4c6e8f0a1b2c3d4e5f60") ?? Data(), as: UTF8.self))
                    }
                }
                Link("See the threat map", destination: URL(string: "https://nicholaslegit-sys.github.io/deadfall/")!)
            } footer: {
                Text("At most once a day: how many threats Deadfall caught of each kind, which kinds of tripwire they sprang, its version, and the anonymous ID the collector gave it so each Mac counts once. No file names, paths, hashes, program names, times or anything about you. The ID is random, forgotten when you switch this off, and replaced after a year.")
                    .foregroundStyle(.secondary)
            }
            Section {
                Toggle("Send crash reports", isOn: $t.sendCrashes).disabled(!t.available)
                DisclosureGroup("Show exactly what's sent") {
                    if let next = t.waiting.first {
                        SentText(next.json)
                        if t.waiting.count > 1 { Text("\(t.waiting.count - 1) more waiting.").font(.caption).foregroundStyle(.secondary) }
                    } else {
                        Text("No crash reports are waiting.").font(.caption).foregroundStyle(.secondary)
                    }
                }
            } footer: {
                Text("When Deadfall or its helper crashes, the next time it opens: where in Deadfall's code, the kind of crash, the chip, and the versions of Deadfall and macOS. Off, Deadfall shows you each one and asks.")
                    .foregroundStyle(.secondary)
            }
            Section {
                Link("What Deadfall sends, and what it never does", destination: URL(string: "https://github.com/nicholaslegit-sys/deadfall/blob/main/docs/privacy.md")!)
            }
        }
        .formStyle(.grouped)
        .task { await t.look() }
    }
}

// MARK: - Apps

private struct AppsSettings: View {
    @State private var token = ""
    @State private var telegramBusy = false
    @State private var telegramNote: String?
    @State private var shortcutNote: String?
    @State private var shortcuts: [String] = []
    @State private var obsidianNote: String?

    var body: some View {
        @Bindable var i = Integrations.shared
        Form {
            Section {
                AppHeader(bundleID: Integrations.shortcutsID, name: "Shortcuts",
                          detail: "Run a shortcut of yours for every catch: text yourself, flash a light, log it anywhere.")
                Picker("Run for every catch", selection: $i.shortcutName) {
                    Text("Nothing").tag(String?.none)
                    ForEach(shortcuts, id: \.self) { Text($0).tag(String?.some($0)) }
                    if let n = i.shortcutName, !shortcuts.contains(n) { Text(n).tag(String?.some(n)) }
                }
                Text("The shortcut gets the catch as a JSON file: title, detail, program, rule, severity, action and date. Read it with Get Dictionary from Input.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    Button("New shortcut…") { NSWorkspace.shared.open(URL(string: "shortcuts://create-shortcut")!) }
                    Button("Refresh list") { loadShortcuts() }
                    Spacer()
                    Button("Run it with a test catch") {
                        guard let n = i.shortcutName else { return }
                        shortcutNote = "Running…"
                        let run = Integrations.runShortcut(n, with: .init(title: "Deadfall test catch", detail: "This is how a catch will look.",
                                                                          program: "/Applications/Example.app/Contents/MacOS/Example",
                                                                          rule: "decoy", severity: "critical", action: "frozen"))
                        Task { shortcutNote = await run.value ? "It ran." : "It didn't run. Open it in Shortcuts to see why." }
                    }
                    .disabled(i.shortcutName == nil)
                }
                if let n = shortcutNote { Text(n).font(.caption).foregroundStyle(.secondary) }
            }
            .task { loadShortcuts() }

            Section {
                AppHeader(bundleID: "ru.keepcoder.Telegram", name: "Telegram",
                          detail: "Get a message on your phone when Deadfall catches something, from a bot only you talk to.")
                if i.telegramReady {
                    LabeledContent("Connected", value: i.telegramBot.isEmpty ? "Your bot" : "@" + i.telegramBot)
                    Toggle("Message me when the screen wakes while my Mac is locked", isOn: Binding(get: { i.wakeAlerts }, set: { i.wakeAlerts = $0 }))
                        .help("For when you leave your Mac somewhere. You'll get one each time you wake it yourself too, at most every five minutes.")
                    HStack {
                        Button("Send a test message") {
                            Task { telegramNote = await i.sendTelegram("Deadfall test: this is how a catch will look.") ? "Sent." : "It didn't go through." }
                        }
                        Spacer()
                        Button("Disconnect", role: .destructive) { i.disconnectTelegram(); telegramNote = nil }
                    }
                } else {
                    if Secrets.get("telegram") == nil {
                        Text("In Telegram, message @BotFather, send /newbot and follow along. Paste the token it gives you here. It's kept in your keychain.")
                            .font(.callout).foregroundStyle(.secondary)
                        SecureField("Bot token", text: $token)
                    }
                    HStack {
                        Button(Secrets.get("telegram") == nil ? "Open BotFather" : "Open @\(i.telegramBot) in Telegram") {
                            if let url = Secrets.get("telegram") == nil ? URL(string: "tg://resolve?domain=BotFather") : i.telegramLink { NSWorkspace.shared.open(url) }
                        }
                        Spacer()
                        if telegramBusy { ProgressView().controlSize(.small) }
                        Button("Connect") {
                            telegramBusy = true
                            Task {
                                telegramNote = await i.connectTelegram(token: Secrets.get("telegram") == nil ? token : nil)
                                token = ""; telegramBusy = false
                            }
                        }
                        .buttonStyle(.inked)
                        .disabled(telegramBusy || (Secrets.get("telegram") == nil && token.isEmpty))
                    }
                }
                if let n = telegramNote { Text(n).font(.caption).foregroundStyle(.secondary) }
            }

            Section {
                AppHeader(bundleID: "md.obsidian", name: "Obsidian",
                          detail: "Keep a note for every catch in your vault, with properties you can sort and search.")
                if let f = i.obsidianFolder {
                    LabeledContent("Notes go to") {
                        Text(Integrations.vault(of: URL(filePath: f)).map { "\($0.lastPathComponent) › " + URL(filePath: f).lastPathComponent }
                             ?? URL(filePath: f).lastPathComponent)
                    }
                    HStack {
                        Button("Write a test note") {
                            obsidianNote = (try? Integrations.writeNote(.init(title: "Deadfall test note", detail: "This is how a catch will look.",
                                                                              program: "/Applications/Example.app/Contents/MacOS/Example",
                                                                              rule: "decoy", severity: "critical", action: "frozen"),
                                                                        in: URL(filePath: f))) != nil ? "Written." : "Deadfall couldn't write there."
                        }
                        Button("Open in Obsidian") { i.openObsidianFolder() }
                        Spacer()
                        Button("Stop") { i.obsidianFolder = nil; obsidianNote = nil }
                    }
                } else {
                    Button("Choose a folder in your vault…") {
                        guard let url = pickFolder() else { return }
                        i.obsidianFolder = url.path
                        obsidianNote = Integrations.vault(of: url) == nil ? "That folder isn't inside an Obsidian vault, so Obsidian won't show the notes." : nil
                    }
                }
                if let n = obsidianNote { Text(n).font(.caption).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }

    private func loadShortcuts() { Task.detached { let names = Integrations.shortcutNames(); await MainActor.run { shortcuts = names } } }

    private func pickFolder() -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true; panel.canChooseFiles = false; panel.canCreateDirectories = true
        panel.prompt = "Use This Folder"
        panel.message = "Choose a folder inside your Obsidian vault for Deadfall's notes, such as a new “Deadfall” folder."
        return panel.runModal() == .OK ? panel.url : nil
    }
}

private struct AppHeader: View {
    let bundleID: String, name: String, detail: String
    var body: some View {
        HStack(spacing: 12) {
            let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID)
            Image(nsImage: url.map { NSWorkspace.shared.icon(forFile: $0.path) } ?? NSImage(systemSymbolName: "app.dashed", accessibilityDescription: nil)!)
                .resizable().frame(width: 36, height: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(name).font(.headline)
                Text(detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct DecoyProfileView: View {
    let protection: Protection
    @State private var choice: DecoyProfile = .personal
    @State private var confirmProfile = false

    var body: some View {
        let eligible = Decoy.catalog.filter { $0.placeable && protection.tripwire.canaries[$0.id] == nil }
        let options = eligible.filter { choice.groups.contains($0.group) && protection.tripwire.disabledDecoys.contains($0.id) }
        let omit = eligible.filter { !choice.groups.contains($0.group) && !protection.tripwire.disabledDecoys.contains($0.id) }
        Section {
            Picker("Suggested profile", selection: $choice) {
                ForEach(DecoyProfile.allCases, id: \.self) { profile in Text(profile.rawValue).tag(profile) }
            }.onAppear {
                let fm = FileManager.default
                let development = ["Xcode", "Visual Studio Code", "Cursor", "Windsurf"].contains { fm.fileExists(atPath: "/Applications/\($0).app") }
                let wallets = Decoy.catalog.contains { $0.group == "Wallets" && $0.conflicts }
                choice = .suggested(development: development, wallets: wallets)
            }
            if options.isEmpty {
                Text("All available decoys in this profile are already selected.")
            } else {
                Text(options.map(\.label).joined(separator: ", ")).font(.callout)
                Button("Enable \(options.count) additional decoys") {
                    protection.tripwire.disabledDecoys.subtract(options.map(\.id))
                }
            }
            if !omit.isEmpty {
                Button("Use only this profile…") { confirmProfile = true }
                    .confirmationDialog("Narrow protection to the \(choice.rawValue) profile?", isPresented: $confirmProfile) {
                        Button("Stage profile changes", role: .destructive) {
                            protection.tripwire.disabledDecoys.formUnion(omit.map(\.id))
                            protection.tripwire.disabledDecoys.subtract(options.map(\.id))
                        }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("Applying will retire these built-in decoys: " + omit.map(\.label).joined(separator: ", ") + ". Custom decoys and canary credentials are unchanged.")
                    }
            }
        } header: {
            Text("Decoy profiles")
        } footer: {
            Text("The suggestion uses installed developer tools and wallet conflicts on this Mac. Use only this profile narrows the built-in selection after confirmation. Occupied locations are skipped. Review the list and apply your changes.")
        }
    }
}
