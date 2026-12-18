import SwiftUI

struct HardeningView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let a = model.audits
        Page(title: a.checks.isEmpty ? "Checking this Mac." : "\(spelled(a.score.passing)) of \(a.score.total) protections are on.",
             subtitle: "Fixes that need administrator rights ask for your password through macOS. Deadfall never sees it.") {
            if !a.checks.isEmpty {
                HStack(spacing: 20) {
                    ScoreRing(value: a.score.passing, total: a.score.total)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(a.score.passing == a.score.total ? "Fully hardened" : "\(counted(a.score.total - a.score.passing, "fix", "fixes")) left")
                            .font(.display(20))
                        Text("Each one closes a door malware on macOS actually uses.").foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(18)
                .panel(seed: 51)
            }
            if let m = a.fixMessage { Text(m).foregroundStyle(.secondary) }
            if let since = a.verifying {
                Text("Checking the latest backup since \(since.formatted(date: .omitted, time: .shortened)). It reads every file, so it takes a while. You can keep using your Mac.")
                    .foregroundStyle(.secondary)
            } else if let v = a.verified { Text(v).foregroundStyle(.secondary) }
            Ledger {
                ForEach(a.checks) { c in
                    LedgerRow(symbol: c.passing ? "checkmark.circle.fill" : "xmark.circle.fill",
                              tone: c.passing ? .calm : .alarm,
                              title: c.title, value: "\(c.state). \(c.why)") {
                        if !c.passing {
                            switch c.fix {
                            case .admin: Button("Turn on") { Task { await a.apply(c) } }.buttonStyle(.inked)
                            case .settings: Button("Open Settings") { Task { await a.apply(c) } }.buttonStyle(.outlined)
                            case .none(let how): Text(how).font(.caption).foregroundStyle(.secondary).frame(maxWidth: 180, alignment: .trailing)
                            }
                        }
                        if let backup = c.verify {
                            if a.verifying != nil { ProgressView().controlSize(.small) }
                            Button("Verify latest backup") { a.verify(backup) }.buttonStyle(.outlined).disabled(a.verifying != nil)
                                .help("Reads every file in the latest backup and compares it with the checksum Time Machine recorded")
                        }
                    }
                }
            }
            Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.outlined).disabled(a.loading)
        }
    }
}

struct NetworkView: View {
    @Environment(AppModel.self) private var model
    @State private var tab = Tab.ports
    @State private var clearing = false

    enum Tab: String, CaseIterable { case ports = "Open ports", connections = "Connections", history = "History", dns = "Encrypted DNS" }

    var body: some View {
        let a = model.audits
        Group {
            switch tab {
            case .ports:
                let exposed = a.listeners.filter(\.exposed)
                Page(title: exposed.isEmpty ? "Nothing here answers your network." :
                        (exposed.count == 1 ? "One program accepts connections from your network." : "\(spelled(exposed.count)) programs accept connections from your network."),
                     subtitle: "Anyone on the same Wi-Fi can reach these. Programs limited to this Mac are listed after them.") {
                    picker
                    Ledger {
                        ForEach(a.listeners) { l in
                            LedgerRow(symbol: l.exposed ? "wifi.exclamationmark" : "desktopcomputer", tone: l.exposed ? .ink : .calm,
                                      title: "\(l.process) on port \(l.port)",
                                      value: (l.exposed ? "Open to your network. " + advice(l) : "This Mac only.") + (l.path.isEmpty ? "" : "\n\(l.path)")) {
                                Text(l.address).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }
                    }
                    Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.outlined).disabled(a.loading)
                }
            case .connections:
                let programs = Dictionary(grouping: a.connections, by: \.owner).sorted { $0.value[0].process.lowercased() < $1.value[0].process.lowercased() }
                Page(title: programs.isEmpty ? "Nothing is talking to the internet right now." :
                        (programs.count == 1 ? "One program is connected to the internet." : "\(spelled(programs.count)) programs are connected to the internet."),
                     subtitle: "Live connections from programs running as you, checked every 15 seconds. macOS's own services and connections inside this Mac aren't shown.") {
                    picker
                    #if DEADFALL_FILTER
                    NetworkGuardView()
                    #endif
                    Ledger {
                        ForEach(programs, id: \.key) { owner, conns in
                            let ports = Set(conns.map(\.port)).sorted { (Int($0) ?? 0) < (Int($1) ?? 0) }
                            LedgerRow(symbol: "arrow.up.right", tone: .calm,
                                      title: "\(conns[0].process), \(conns.count == 1 ? "one connection" : "\(conns.count) connections")",
                                      value: conns.prefix(6).map { "\($0.remote) (\($0.proto))" }.joined(separator: "\n")
                                        + (conns.count > 6 ? "\nand \(conns.count - 6) more" : "") + (owner.hasPrefix("/") ? "\n\(owner)" : "")) {
                                Text(ports.count == 1 ? "Port \(ports[0])" : "Ports \(ports.prefix(4).joined(separator: ", "))\(ports.count > 4 ? "…" : "")")
                                    .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }
                    }
                    Button("Check again") { Task { await a.pollNetwork() } }.buttonStyle(.outlined)
                }
            case .history:
                Page(title: a.signals == 0 ? "No network signals yet." : a.signals == 1 ? "One network signal so far." : "\(a.signals.formatted()) network signals so far.",
                     subtitle: "Every connection and open port Deadfall has seen, newest first. One that opens and closes between checks can be missed.") {
                    HStack {
                        picker
                        Spacer()
                        Button("Clear all", role: .destructive) { clearing = true }.buttonStyle(.outlined).disabled(a.signals == 0)
                    }
                    Ledger {
                        ForEach(a.history) { s in
                            let open = s.listening && Listener(process: "", pid: 0, path: "", address: s.what).exposed
                            LedgerRow(symbol: s.listening ? (open ? "wifi.exclamationmark" : "desktopcomputer") : "arrow.up.right",
                                      tone: open ? .ink : .calm,
                                      title: s.listening ? "\(s.process) opened port \(s.what.split(separator: ":").last ?? "")" : "\(s.process) connected to \(s.what)",
                                      value: "First seen \(s.first.formatted(date: .abbreviated, time: .shortened)), last seen \(s.last.formatted(.relative(presentation: .named)))."
                                        + (s.opened > 1 ? " Seen opening \(s.opened) times." : "") + (open ? " Open to your network." : "")
                                        + (s.path.isEmpty ? "" : "\n\(s.path)")) {
                                Text(s.what).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }
                    }
                    if a.signals > a.history.count {
                        Text("Showing the newest \(a.history.count) of \(a.signals.formatted()).").font(.caption).foregroundStyle(.tertiary)
                    }
                }
                .alert("Clear the network history?", isPresented: $clearing) {
                    Button("Clear all", role: .destructive) { SettingsLock.shared.guarded("clear the network history") { a.clearHistory() } }
                    Button("Cancel", role: .cancel) {}
                } message: { Text("All \(a.signals.formatted()) signals are deleted. Deadfall starts recording again at its next check.") }
            case .dns:
                EncryptedDNSPage(picker: picker)
            }
        }
    }

    private var picker: some View {
        Picker("Show", selection: $tab) { ForEach(Tab.allCases, id: \.self) { Text($0.rawValue) } }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
    }

    private func advice(_ l: Listener) -> String {
        let name = l.process.lowercased()
        if name.contains("ollama") { return "Turn off “Expose Ollama to the network” in Ollama's settings unless another device uses it." }
        if name.contains("rapportd") || name.contains("sharingd") || name.contains("controlce") { return "Apple's Continuity service; expected." }
        if name.contains("spotify") { return "Spotify Connect; expected if you cast to speakers." }
        return "If no other device uses it, set it to listen on 127.0.0.1."
    }
}

struct StartupView: View {
    @Environment(AppModel.self) private var model
    /// Full rows per place, the ones to check first; the rest are plain lines behind "+N more". A long list is noise, and costs frames.
    private let cap = 6

    var body: some View {
        let a = model.audits
        let concerning = a.startup.filter { !$0.concerns.isEmpty }.count
        Page(title: concerning == 0 ? "Every startup item checks out." :
                (concerning == 1 ? "One startup item needs a look." : "\(spelled(concerning)) startup items need a look."),
             subtitle: "Everything that starts on its own, grouped by where it hides. Malware nearly always installs something here to survive a restart.") {
            if let m = a.fixMessage { Text(m).foregroundStyle(.secondary) }
            if let n = a.startupNote { Text(n).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true) }
            ForEach(Footholds.Kind.allCases, id: \.self) { kind in
                let items = a.startup.filter { $0.kind == kind }.sorted { ($0.concerns.isEmpty ? 1 : 0, $0.label) < ($1.concerns.isEmpty ? 1 : 0, $1.label) }
                if !items.isEmpty {
                    let flagged = items.filter { !$0.concerns.isEmpty }.count
                    SectionTitle(text: kind.rawValue + (flagged > 0 ? ", \(flagged) to check" : ""), detail: kind.detail)
                    Ledger {
                        ForEach(items.prefix(cap)) { row($0) }
                        if items.count > cap { MoreRows(items: Array(items.dropFirst(cap))) { line($0) } }
                    }
                }
            }
            if !a.extensions.isEmpty {
                SectionTitle(text: "System and kernel extensions", detail: "Network filters, drivers and security tools running with deep system access.")
                Ledger {
                    ForEach(a.extensions) { e in
                        LedgerRow(symbol: "puzzlepiece.extension.fill", tone: e.enabled ? .ink : .calm,
                                  title: e.name, value: "\(e.bundleID), team \(e.team)") {
                            Text(e.enabled ? "Enabled" : "Installed, disabled").foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.outlined).disabled(a.loading)
        }
    }

    /// One plain line for the rows past the cap, with the full row's actions in its menu.
    private func line(_ item: StartupItem) -> some View {
        HStack(spacing: 8) {
            Image(systemName: item.concerns.isEmpty ? "checkmark" : "exclamationmark.triangle.fill")
                .foregroundStyle(item.concerns.isEmpty ? Palette.slateInk : Palette.ink).frame(width: 16)
            Text(item.label).truncationMode(.middle)
            Spacer(minLength: 8)
            Text(item.concerns.first ?? item.scope).foregroundStyle(item.concerns.isEmpty ? AnyShapeStyle(.secondary) : AnyShapeStyle(Palette.ink))
        }
        .help(([item.program] + item.concerns).joined(separator: "\n"))
        .contextMenu {
            if item.program.hasPrefix("/") {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.kind == .launchd ? item.plist : item.program)]) }
            }
            if item.kind == .launchd && item.scope == "You" {
                Button("Remove", role: .destructive) { Task { await model.audits.remove(item, into: model.quarantine) } }
            }
        }
    }

    private func row(_ item: StartupItem) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconTile(symbol: item.concerns.isEmpty ? "checkmark" : "exclamationmark", tone: item.concerns.isEmpty ? .calm : .ink, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(item.label).font(.headline).lineLimit(2).truncationMode(.middle)
                if item.program != item.label { Text(item.program).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled) }
                Text(([item.scope] + [item.signature?.label].compactMap { $0 }).joined(separator: ". ") + ".").font(.caption).foregroundStyle(.tertiary)
                if !item.concerns.isEmpty {
                    Text(item.concerns.joined(separator: ". ") + ".").font(.callout).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                }
                if item.signature != nil { VTLookup(path: item.program) }
            }
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 8) {
                if item.program.hasPrefix("/") {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.kind == .launchd ? item.plist : item.program)]) }
                        .buttonStyle(.outlined)
                }
                if item.kind == .launchd && item.scope == "You" {
                    Button("Remove", role: .destructive) { Task { await model.audits.remove(item, into: model.quarantine) } }
                        .buttonStyle(.outlined).help("Stop it now and move its plist to Quarantine")
                }
            }
        }
        .padding(.vertical, 12)
    }
}

struct BrowserExtensionsView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let a = model.audits
        let outside = a.browserExtensions.filter { !$0.origin.isEmpty }.count
        Page(title: a.browserExtensions.isEmpty && !a.blockedBrowsers.isEmpty ? "Deadfall couldn't check your browsers." :
                outside == 0 ? "Every browser extension came from a store." :
                (outside == 1 ? "One browser extension came from outside a store." : "\(spelled(outside)) browser extensions came from outside a store."),
             subtitle: "An extension that can read every website sees what you type there, passwords included, and can take over your logged-in sessions. Store extensions are at least reviewed; the rest aren't.") {
            if !model.safety.extensionChanges.isEmpty {
                SectionTitle(text: "Changes to review", detail: "Compared with the last accepted list. Declared authors and update URLs are metadata, not proof of store ownership.")
                ForEach(Array(model.safety.extensionChanges.enumerated()), id: \.offset) { entry in
                    Label(entry.element, systemImage: "exclamationmark.triangle")
                }
                Button("Accept current extension settings") {
                    Task { await model.safety.acknowledge(a.browserExtensions) }
                }.buttonStyle(.outlined)
            }
            if !a.blockedBrowsers.isEmpty {
                Text("macOS wouldn't let Deadfall look inside \(a.blockedBrowsers.formatted()), so their extensions weren't checked. Give Deadfall Full Disk Access in System Settings, then check again.")
                    .foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
            }
            Ledger {
                if a.browserExtensions.isEmpty && a.blockedBrowsers.isEmpty {
                    LedgerRow(symbol: "puzzlepiece.extension", tone: .calm, title: "No extensions found.",
                              value: "Covers Chrome, Brave, Edge, Vivaldi, Opera, Arc and Chromium.") { EmptyView() }
                }
                ForEach(a.browserExtensions) { e in
                    HStack(alignment: .top, spacing: 14) {
                        IconTile(symbol: e.origin.isEmpty ? "puzzlepiece.extension.fill" : "exclamationmark", tone: e.origin.isEmpty ? .calm : .ink, size: 32)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(e.name).font(.headline)
                            Text("\(e.browser)\(e.enabled ? "" : ", turned off"). \(e.extID)").font(.caption).foregroundStyle(.tertiary).textSelection(.enabled)
                            if !e.powers.isEmpty { Text(e.powers.joined(separator: ". ") + ".").foregroundStyle(.secondary) }
                            if !e.origin.isEmpty {
                                Text(e.origin.joined(separator: ". ") + ". If you didn't add it, remove it on \(e.browser)'s Extensions page.")
                                    .font(.callout).foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        Spacer(minLength: 12)
                        Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(filePath: e.folder)]) }.buttonStyle(.outlined)
                    }
                    .padding(.vertical, 12)
                }
            }
            Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.outlined).disabled(a.loading)
        }
    }
}
