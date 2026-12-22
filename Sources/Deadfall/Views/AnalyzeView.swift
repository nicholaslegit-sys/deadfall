import SwiftUI
import UniformTypeIdentifiers

/// "Analyze an app": a local report on any .app, VirusTotal lookups, an opt-in upload, and a way into the cage.
struct AnalyzeView: View {
    @Environment(AppModel.self) private var model
    @State private var choosing = false
    @State private var dropping = false
    @State private var confirming = false
    @State private var hasKey = false                  // read once in .task, not on every redraw
    @State private var removing = false
    @State private var removed: String?
    @State private var inspecting: URL?
    @State private var apps: [URL] = []
    @State private var filter = ""

    var body: some View {
        let a = model.analyzer
        Group {
            if let app = model.analyzing {
                if let r = a.report {
                    Page(title: r.headline, subtitle: r.detail) { report(r) }
                } else {
                    Page(title: "Looking inside \(app.deletingPathExtension().lastPathComponent)…",
                         subtitle: "Checking its signature with every part inside it, and asking Gatekeeper. Big apps take a little while.") {
                        ProgressView().controlSize(.large).frame(maxWidth: .infinity).padding(40)
                    }
                }
            } else {
                Page(title: "Look inside an app before you trust it.",
                     subtitle: "Deadfall reads who signed it, whether anyone changed it since, what it installed and where it came from. Nothing leaves your Mac unless you ask.") {
                    if let removed { Text(removed).font(.headline) }
                    diskImage
                    dropZone
                    appList
                }
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            open(url)
            return true
        } isTargeted: { dropping = $0 }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result { open(url) }
        }
        .sheet(isPresented: Binding(get: { inspecting != nil }, set: { if !$0 { inspecting = nil } })) {
            if let inspecting { InspectorView(url: inspecting) }
        }
        .sheet(isPresented: $removing) {
            if let r = a.report { RemoveSheet(report: r) { removed = $0; model.analyzing = nil } }
        }
        .onChange(of: model.analyzing) { if $1 != nil { removed = nil } }
        .task { hasKey = Secrets.get("virustotal") != nil }
    }

    /// An app gets the full analysis; any other file goes straight to the inspector, for its signature.
    private func open(_ url: URL) {
        if url.pathExtension == "app" { model.analyzing = url } else { inspecting = url }
    }

    /// Every app in the Applications folders, so you can pick one without Finder. Open ones are marked.
    @ViewBuilder private var appList: some View {
        let running = Set(NSWorkspace.shared.runningApplications.compactMap { $0.bundleURL?.standardizedFileURL.path })
        let shown = filter.isEmpty ? apps : apps.filter { $0.lastPathComponent.localizedCaseInsensitiveContains(filter) }
        SectionTitle(text: "Your apps", detail: "Analyze one for a verdict, or look inside it part by part: signatures, libraries and entitlements.")
        TextField("Search your apps", text: $filter).textFieldStyle(.roundedBorder).frame(maxWidth: 320)
        Ledger {
            LazyVStack(spacing: 0) {
                ForEach(shown, id: \.self) { app in
                    HStack(spacing: 10) {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: app.path)).resizable().frame(width: 26, height: 26)
                        Text(app.deletingPathExtension().lastPathComponent)
                        if running.contains(app.standardizedFileURL.path) { Text("Open now").font(.caption).foregroundStyle(Palette.slateInk) }
                        Spacer(minLength: 8)
                        Button("Look inside") { inspecting = app }.buttonStyle(.outlined)
                        Button("Analyze") { model.analyzing = app }.buttonStyle(.outlined)
                    }
                    .padding(.vertical, 6)
                    .help(app.path)
                }
            }
        }
        .task { if apps.isEmpty { apps = await Task.detached { Inspector.installedApps() }.value } }
    }

    /// The last disk image opened, as Deadfall checked it when it mounted.
    @ViewBuilder private var diskImage: some View {
        if let v = model.analyzer.volume {
            SectionTitle(text: "The disk image “\(v.name)”", detail: v.problems.isEmpty ? "Checked when it opened. Nothing on it looks wrong."
                                                                                     : "Checked when it opened. Read this before you open anything on it.")
            Ledger {
                if v.problems.isEmpty { LedgerRow(symbol: "checkmark", tone: .calm, title: "Nothing wrong found.", value: "") }
                ForEach(v.problems, id: \.self) { LedgerRow(symbol: "exclamationmark.triangle.fill", tone: .alarm, title: $0, value: "") }
                ForEach(v.apps, id: \.self) { app in
                    LedgerRow(symbol: "app.fill", tone: .ink, title: app.lastPathComponent, value: app.path) {
                        Button("Analyze") { model.analyzing = app }.buttonStyle(.outlined).disabled(model.analyzing == app)
                    }
                }
            }
        }
    }

    private var dropZone: some View {
        HStack(spacing: 22) {
            Seal(tone: .ink, size: 120) { Image(systemName: "stethoscope").font(.system(size: 44, weight: .bold)) }
            VStack(alignment: .leading, spacing: 10) {
                Text("Drop an app here to look inside it, or any file to see who signed it.").font(.headline)
                Button { choosing = true } label: { Label("Choose…", systemImage: "folder.fill") }
                    .buttonStyle(.inked).controlSize(.large)
                Text("Or press Analyze on anything Deadfall caught.").font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .padding(22)
        .panel(seed: 41, pressed: dropping)
    }

    @ViewBuilder private func report(_ r: Analysis.Report) -> some View {
        let caught = model.protection.incidents.filter { $0.exe == r.app.path || $0.exe.hasPrefix(r.app.path + "/") }
        header(r, caught: caught.count)
        if let v = model.analyzer.volume, r.app.path.hasPrefix(v.path + "/") { diskImage }

        SectionTitle(text: "Who signed it", detail: "A signature says who made it and proves nothing changed since. Gatekeeper is the check macOS runs when you open it.")
        Ledger {
            let m = r.main
            LedgerRow(symbol: "signature", tone: m.signer.tone, title: m.signer.label,
                      value: [m.leaf, m.team.map { "Team \($0)" }, m.signed.map { "Signed \($0.formatted(date: .long, time: .omitted))" }]
                        .compactMap { $0 }.joined(separator: "\n"))
            if m.signer != .apple && m.signer != .unsigned {
                LedgerRow(symbol: m.runtime ? "lock.shield.fill" : "lock.open.fill", tone: m.runtime ? .calm : .ink,
                          title: m.runtime ? "Tamper protection is on" : "Tamper protection is off",
                          value: m.runtime ? "macOS stops other programs from slipping code into it." : "Other programs can slip code into it while it runs.")
            }
            LedgerRow(symbol: r.gatekeeper.accepted ? "checkmark.seal.fill" : "xmark.seal.fill",
                      tone: r.gatekeeper.accepted ? .calm : .alarm,
                      title: r.gatekeeper.accepted ? "Gatekeeper lets it open" : "Gatekeeper won't open it without your say-so",
                      value: [r.gatekeeper.source, r.gatekeeper.origin.map { "Signed by: \($0)" }].compactMap { $0 }.joined(separator: "\n"))
            ForEach(r.nested, id: \.self) { LedgerRow(symbol: "shippingbox.fill", tone: .ink, title: "A part inside it", value: $0) }
            ForEach(r.hijacks, id: \.self) {
                LedgerRow(symbol: "exclamationmark.triangle.fill", tone: .ink, title: "Another program could slip code into it", value: $0)
            }
        }

        if !r.changed.isEmpty {
            SectionTitle(text: "Signs it was changed", detail: "Any one of these means this isn't the copy its developer published.")
            Ledger { ForEach(r.changed, id: \.self) { LedgerRow(symbol: "exclamationmark.triangle.fill", tone: .alarm, title: $0, value: "") } }
        }

        SectionTitle(text: "What it can do", detail: "Special powers in its signature, what macOS may ask you to allow, and helpers it carries.")
        Ledger {
            if r.powers.isEmpty && r.asks.isEmpty && r.bundled.isEmpty {
                LedgerRow(symbol: "checkmark", tone: .calm, title: "Nothing unusual.", value: "It claims no special powers and carries no helpers.")
            }
            ForEach(r.powers, id: \.self) { LedgerRow(symbol: "bolt.fill", tone: .ink, title: $0, value: "") }
            ForEach(r.asks, id: \.self) { LedgerRow(symbol: "hand.raised.fill", tone: .ink, title: "Can ask for access", value: $0) }
            ForEach(r.bundled, id: \.self) { LedgerRow(symbol: "gearshape.2.fill", tone: .ink, title: "Carries a helper", value: $0) }
        }

        SectionTitle(text: "What it installed", detail: "Background services and startup items that belong to it. Deadfall only reads them.")
        Ledger {
            if r.helpers.isEmpty {
                LedgerRow(symbol: "checkmark", tone: .calm, title: "Nothing installed.", value: "No background service or startup item points to it.")
            }
            ForEach(r.helpers) { h in
                LedgerRow(symbol: h.root ? "person.badge.key.fill" : "person.fill", tone: h.root ? .alarm : .ink, title: h.label,
                          value: [h.root ? "Runs as administrator (root), from startup." : "Runs as you, when you log in.",
                                  h.program, "Signed: " + h.signer.label,
                                  h.sameAsBundled.map { $0 ? "Same as the copy inside the app." : "Not the same as the copy inside the app, often an older one left from before an update." }]
                            .compactMap { $0 }.joined(separator: "\n")) {
                    Button("Show in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([h.plist, h.program].filter { !$0.isEmpty }.map { URL(fileURLWithPath: $0) })
                    }.buttonStyle(.outlined)
                }
            }
        }

        SectionTitle(text: "Where it came from")
        Ledger { LedgerRow(symbol: "arrow.down.circle.fill", tone: .ink, title: r.origin, value: "") }

        SectionTitle(text: "What Deadfall caught", detail: "What the real-time helper saw this app do on your Mac.")
        Ledger {
            if caught.isEmpty {
                LedgerRow(symbol: "checkmark", tone: .calm, title: "Nothing caught.", value: "Deadfall's helper hasn't flagged anything it did.")
            }
            ForEach(caught.prefix(20)) { i in
                LedgerRow(symbol: i.level.symbol, tone: i.level.tone, title: i.title, value: "\(i.detail)\n\(i.date.relative)")
            }
        }

        SectionTitle(text: "Deadfall's scan", detail: "Every file inside it, against the hash lists and every rule set.")
        scan

        SectionTitle(text: "Look it up", detail: "Looking up a fingerprint sends only the fingerprint: to VirusTotal, CIRCL, AlienVault OTX, and the other services you've added keys for.")
        virusTotal(r)

        SectionTitle(text: "Watch it run")
        Ledger {
            LedgerRow(symbol: "lock.app.dashed", tone: .ink, title: "Run it in the cage",
                      value: "It opens in a fake home stocked with trash passwords, keys and wallets, so you see what it reaches for without risking yours.") {
                Button("Run it in the cage") { _ = model.cage.open(r.app); model.selection = .cage }.buttonStyle(.inked)
            }
        }

        SectionTitle(text: "Remove it")
        Ledger {
            let refusal = Uninstall.refusal(app: r.app, bundleID: r.bundleID, signer: r.main.signer)
            LedgerRow(symbol: "trash.fill", tone: .alarm, title: "Remove it and what it left",
                      value: refusal ?? "The app, its helpers, settings, caches and containers, all to the Trash. You pick what goes.") {
                Button("Remove…") { removing = true }.buttonStyle(.outlined).disabled(refusal != nil)
            }
        }
    }

    private func header(_ r: Analysis.Report, caught: Int) -> some View {
        let tone: Tone = switch r.level { case .good: .calm; case .warn: .ink; case .bad: .alarm }
        return HStack(alignment: .top, spacing: 18) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: r.app.path)).resizable().frame(width: 72, height: 72)
            VStack(alignment: .leading, spacing: 4) {
                Text(r.name).font(.display(22)).offRegister(1.5).accessibilityAddTraits(.isHeader)
                Text([r.version.isEmpty ? nil : "Version \(r.version)", r.bundleID.isEmpty ? nil : r.bundleID].compactMap { $0 }.joined(separator: " · "))
                    .foregroundStyle(.secondary).textSelection(.enabled)
                Text(r.app.path).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                if caught > 0 {
                    Text(caught == 1 ? "Deadfall caught it once." : "Deadfall caught it \(spelled(caught).lowercased()) times.")
                        .font(.callout.weight(.semibold)).foregroundStyle(Palette.rust)
                }
                HStack {
                    Button("Look inside") { inspecting = r.app }.buttonStyle(.outlined)
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([r.app]) }.buttonStyle(.outlined)
                    Button("Choose another…") { choosing = true }.buttonStyle(.outlined)
                    if Uninstall.refusal(app: r.app, bundleID: r.bundleID, signer: r.main.signer) == nil {
                        if r.level == .bad {
                            Button("Remove…") { removing = true }.buttonStyle(.alarm)
                        } else {
                            Button("Remove…") { removing = true }.buttonStyle(.outlined)
                        }
                    }
                }
                .padding(.top, 6)
            }
            Spacer(minLength: 0)
            IconTile(symbol: r.level == .good ? "checkmark" : r.level == .warn ? "exclamationmark" : "xmark", tone: tone, size: 44)
        }
        .padding(22)
        .panel(tone == .alarm ? .alarm : .ink, seed: 42)
    }

    @ViewBuilder private var scan: some View {
        let a = model.analyzer
        if let findings = a.findings {
            if findings.isEmpty, let c = a.coverage, c.incomplete || c.guarded != nil {
                Ledger {
                    LedgerRow(symbol: "exclamationmark", tone: .ink, title: ScanCoverage.result(threats: 0, files: 1, coverage: c), value: c.notes.joined(separator: "\n"))
                }
            } else if findings.isEmpty {
                Ledger { LedgerRow(symbol: "checkmark", tone: .calm, title: "Clean. Nothing found.", value: "") }
            } else {
                Ledger {
                    ForEach(findings) { f in
                        FindingRow(finding: f,
                                   quarantine: { if (try? model.quarantine.add(f)) != nil { a.findings?.removeAll { $0.id == f.id } } },
                                   ignore: { SettingsLock.shared.guarded("ignore a finding") { model.scanner.ignore(f); a.findings?.removeAll { $0.id == f.id } } })
                    }
                }
            }
        } else {
            Ledger {
                LedgerRow(symbol: "magnifyingglass", tone: .ink, title: "Scanning every file in it…", value: "") { ProgressView().controlSize(.small) }
            }
        }
    }

    @ViewBuilder private func virusTotal(_ r: Analysis.Report) -> some View {
        let a = model.analyzer
        Ledger {
            if !hasKey {
                LedgerRow(symbol: "key.fill", tone: .ink, title: "Add a VirusTotal API key for its 70 engines",
                          value: "It's free. Paste it under Keys on the Threat database page, then come back.") {
                    Button("Open Threat database") { model.selection = .database }.buttonStyle(.outlined)
                }
            }
            ForEach(r.hashes, id: \.sha) { h in
                HStack(alignment: .top, spacing: 14) {
                    IconTile(symbol: "number", tone: .ink, size: 32)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(h.label).font(.headline)
                        Text(h.sha).font(.caption.monospaced()).fontDesign(.monospaced).foregroundStyle(.secondary).textSelection(.enabled)
                        if hasKey { VTLookup(path: h.path, sha: h.sha) }
                        MoreLookups(path: h.path, sha: h.sha)
                    }
                    Spacer(minLength: 0)
                }
                .padding(.vertical, 11)
            }
            if hasKey { sandbox(r, a) }
        }
        .alert("Send \(r.name) to VirusTotal?", isPresented: $confirming) {
            Button("Send it", role: .destructive) { a.send() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Deadfall zips the whole app and uploads it with your API key. VirusTotal shares uploaded files and their reports with its community and paying customers, and it can't be taken back. Don't send apps that hold your own data or licences.")
        }
    }

    @ViewBuilder private func sandbox(_ r: Analysis.Report, _ a: Analyzer) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 14) {
                IconTile(symbol: "icloud.and.arrow.up.fill", tone: .ink, size: 32)
                VStack(alignment: .leading, spacing: 3) {
                    Text("VirusTotal's sandbox").font(.headline)
                    Text("Runs the app on VirusTotal's Mac and records what it does. A new copy has never been seen there, so its fingerprint alone tells you nothing.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 12)
                if a.sent == nil && a.step == nil {
                    Button("Send to VirusTotal's sandbox…") { confirming = true }.buttonStyle(.outlined)
                }
            }
            if let step = a.step {
                HStack(spacing: 8) { ProgressView().controlSize(.small); Text(a.held ? "Waiting for VirusTotal's limit…" : step).foregroundStyle(.secondary) }
            }
            if let p = a.problem {
                Text(p).foregroundStyle(Palette.rust)
                if a.tooBig { Link("Open VirusTotal's upload page", destination: VirusTotal.uploadPage).font(.callout) }
            }
            if a.stillWorking {
                Text("VirusTotal is still working on it.").foregroundStyle(Palette.ink)
            }
            if let d = a.detections { VTVerdicts(report: d, what: "app") }
            if let b = a.behaviour { behaviour(b) }
            if let note = a.behaviourNote { Text(note).foregroundStyle(.secondary) }
            if let sent = a.sent {
                HStack(spacing: 14) {
                    Link("Open the sandbox report", destination: URL(string: "https://www.virustotal.com/gui/file/\(sent.sha)/behavior")!)
                    if a.step == nil && (a.stillWorking || a.behaviour == nil) {
                        Button("Check again") { a.checkAgain() }.buttonStyle(.outlined)
                    }
                }
                .font(.callout)
                Text("VirusTotal's sandbox has no iCloud Keychain and none of your data, so a clean run doesn't clear the app, and a keychain read alone isn't proof of theft.")
                    .font(.caption).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 11)
    }

    private func behaviour(_ b: VirusTotal.Behaviour) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if !b.highlights.isEmpty { lines("Went for what stealers want", b.highlights, Palette.rust) }
            lines("Ran commands", b.commands, nil)
            lines("Started programs", b.processes, nil)
            lines("Looked up", b.hosts, nil)
            lines("Web requests", b.urls, nil)
            lines("Connected to", b.traffic, nil)
            lines("Matched attack techniques", b.techniques, Palette.ink)
            lines("Sandbox verdicts", b.verdicts + b.tags, nil)
        }
    }

    @ViewBuilder private func lines(_ title: String, _ items: [String], _ color: Color?) -> some View {
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.semibold)).foregroundStyle(color ?? .primary)
                ForEach(Array(items.prefix(8).enumerated()), id: \.offset) { _, s in
                    Text(s).font(.caption.monospaced()).fontDesign(.monospaced).foregroundStyle(color ?? .secondary).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                }
                if items.count > 8 { Text("and \(items.count - 8) more").font(.caption).foregroundStyle(.tertiary) }
            }
        }
    }

}

/// AppCleaner's job: the app and everything it left. Ticked when Deadfall is sure it's the app's; all of it to the Trash.
private struct RemoveSheet: View {
    let report: Analysis.Report
    let done: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var items: [Uninstall.Item]?
    @State private var ticked = Set<String>()
    @State private var working = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Remove \(report.name) and what it left?").font(.title2.bold())
            Text("Everything ticked goes to the Trash, so you can put it back until you empty it. Files found only by name may belong to another app, so they start unticked.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let items {
                List(items) { i in
                    HStack(alignment: .top) {
                        Toggle(isOn: Binding(get: { ticked.contains(i.path) },
                                             set: { if $0 { ticked.insert(i.path) } else { ticked.remove(i.path) } })) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(i.why)
                                Text(i.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(i.path)
                                if i.admin { Text("Asks for your password").font(.caption).foregroundStyle(.tertiary) }
                            }
                        }
                        .toggleStyle(.checkbox)
                        Spacer()
                        Text(i.size.formatted(.byteCount(style: .file))).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                }
                .frame(minHeight: 280)
            } else {
                ProgressView("Looking for what it left…").frame(maxWidth: .infinity, minHeight: 280)
            }
            if let problem { Text(problem).foregroundStyle(Palette.rust).fixedSize(horizontal: false, vertical: true) }
            HStack {
                let chosen = items?.filter { ticked.contains($0.path) } ?? []
                Text("\(chosen.count) ticked, \(chosen.reduce(0) { $0 + $1.size }.formatted(.byteCount(style: .file)))").foregroundStyle(.secondary)
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Move to Trash", role: .destructive) { SettingsLock.shared.guarded("move an app to the Trash") { await remove(chosen) } }
                    .buttonStyle(.alarm).disabled(chosen.isEmpty || working)
            }
        }
        .padding(24)
        .frame(width: 640)
        .task {
            let (app, id, name, helpers) = (report.app, report.bundleID, report.name, report.helpers)
            // Only a developer Apple vouches for: a broken or self-made signature can name any developer's team.
            let team = Uninstall.vouched(report.main.signer) ? report.main.team : nil
            let groups = report.main.entitlements["com.apple.security.application-groups"] as? [String] ?? []
            let claimed = !id.isEmpty && NSWorkspace.shared.urlsForApplications(withBundleIdentifier: id)
                .contains { $0.standardizedFileURL.path != app.standardizedFileURL.path }
            let found = await Task.detached {
                Uninstall.leftovers(app: app, bundleID: id, name: name, helpers: helpers, groups: groups, team: team, claimed: claimed)
            }.value
            ticked = Set(found.filter(\.sure).map(\.path))
            items = found
        }
    }

    private func remove(_ chosen: [Uninstall.Item]) async {
        working = true
        defer { working = false }
        problem = nil
        if chosen.contains(where: { $0.path == report.app.standardizedFileURL.path }), !(await Uninstall.quit(report.app)) {
            problem = "\(report.name) didn't quit. Quit it yourself, then try again."
            return
        }
        let r = await Uninstall.remove(chosen)
        let left = r.failed.isEmpty ? "" : " Still here: \(r.failed.joined(separator: ", "))."
        if r.failed.isEmpty || !FileManager.default.fileExists(atPath: report.app.path) {
            done("Moved \(r.moved == 1 ? "1 item" : "\(r.moved) items") of \(report.name) to the Trash." + left)
            dismiss()
        } else {
            problem = (r.cancelled ? "You cancelled the password dialog, so the items that needed it stayed." : "Some items didn't move.") + left
            items = items?.filter { FileManager.default.fileExists(atPath: $0.path) }
        }
    }
}
