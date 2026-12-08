import SwiftUI

struct HardeningView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let a = model.audits
        Page(title: a.checks.isEmpty ? "Checking this Mac." : "\(spelled(a.score.passing)) of \(a.score.total) protections are on.",
             subtitle: "Fixes that need administrator rights ask for your password through macOS. Deadfall never sees it.") {
            if !a.checks.isEmpty {
                HStack(spacing: 20) {
                    ScoreRing(value: a.score.passing, total: a.score.total, hue: a.score.passing == a.score.total ? .good : .lock)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(a.score.passing == a.score.total ? "Fully hardened" : "\(counted(a.score.total - a.score.passing, "fix", "fixes")) left")
                            .font(.display(20))
                        Text("Each one closes a door malware on macOS actually uses.").foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(18)
                .glassEffect(.regular.tint(Hue.lock.a.opacity(0.08)), in: .rect(cornerRadius: 24))
            }
            if let m = a.fixMessage { Text(m).foregroundStyle(.secondary) }
            Ledger {
                ForEach(a.checks) { c in
                    LedgerRow(symbol: c.passing ? "checkmark.circle.fill" : "xmark.circle.fill",
                              tint: c.passing ? Palette.lichen : Palette.flare,
                              title: c.title, value: "\(c.state). \(c.why)") {
                        if !c.passing {
                            switch c.fix {
                            case .admin: Button("Turn on") { Task { await a.apply(c) } }.buttonStyle(.glassProminent)
                            case .settings: Button("Open Settings") { Task { await a.apply(c) } }.buttonStyle(.glass)
                            case .none(let how): Text(how).font(.caption).foregroundStyle(.secondary).frame(maxWidth: 180, alignment: .trailing)
                            }
                        }
                    }
                }
            }
            Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.glass).disabled(a.loading)
        }
    }
}

struct NetworkView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let a = model.audits
        let exposed = a.listeners.filter(\.exposed)
        Page(title: exposed.isEmpty ? "Nothing here answers your network." :
                (exposed.count == 1 ? "One program accepts connections from your network." : "\(spelled(exposed.count)) programs accept connections from your network."),
             subtitle: "Anyone on the same Wi-Fi can reach these. Programs limited to this Mac are listed after them.") {
            Ledger {
                ForEach(a.listeners) { l in
                    LedgerRow(symbol: l.exposed ? "wifi.exclamationmark" : "desktopcomputer", tint: l.exposed ? Palette.brass : Palette.lichen,
                              title: "\(l.process) on port \(l.port)",
                              value: (l.exposed ? "Open to your network. " + advice(l) : "This Mac only.") + (l.path.isEmpty ? "" : "\n\(l.path)")) {
                        Text(l.address).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            }
            Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.glass).disabled(a.loading)
        }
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

    var body: some View {
        let a = model.audits
        let concerning = a.startup.filter { !$0.concerns.isEmpty }.count
        Page(title: concerning == 0 ? "Every startup item checks out." :
                (concerning == 1 ? "One startup item needs a look." : "\(spelled(concerning)) startup items need a look."),
             subtitle: "Programs that start on their own. Malware nearly always installs one to survive a restart.") {
            if let m = a.fixMessage { Text(m).foregroundStyle(.secondary) }
            Ledger {
                ForEach(a.startup) { item in
                    HStack(alignment: .top, spacing: 14) {
                        IconTile(symbol: item.concerns.isEmpty ? "checkmark" : "exclamationmark", hue: item.concerns.isEmpty ? .good : .warn, size: 32)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(item.label).font(.headline)
                            Text(item.program).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                            Text("\(item.scope). \(item.signature.label).").font(.caption).foregroundStyle(.tertiary)
                            if !item.concerns.isEmpty {
                                Text(item.concerns.joined(separator: ". ") + ".").font(.callout).foregroundStyle(Palette.brass)
                            }
                            VTLookup(path: item.program)
                        }
                        Spacer(minLength: 12)
                        VStack(alignment: .trailing, spacing: 8) {
                            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.plist)]) }
                                .buttonStyle(.glass)
                            if item.scope == "You" {
                                Button("Remove", role: .destructive) { Task { await a.remove(item, into: model.quarantine) } }
                                    .buttonStyle(.glass).help("Stop it now and move its plist to Quarantine")
                            }
                        }
                    }
                    .padding(.vertical, 12)
                }
            }
            if !a.extensions.isEmpty {
                SectionTitle(text: "System extensions", detail: "Network filters, drivers and security tools running with deep system access.")
                Ledger {
                    ForEach(a.extensions) { e in
                        LedgerRow(symbol: "puzzlepiece.extension.fill", tint: e.enabled ? Palette.brass : Palette.dusk,
                                  title: e.name, value: "\(e.bundleID), team \(e.team)") {
                            Text(e.enabled ? "Enabled" : "Installed, disabled").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }
}
