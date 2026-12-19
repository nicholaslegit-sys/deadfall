import SwiftUI
import UniformTypeIdentifiers

struct ScanView: View {
    @Environment(AppModel.self) private var model
    @State private var choosingFolder = false
    @State private var dropping = false
    @State private var problem: String?

    var body: some View {
        @Bindable var s = model.scanner
        Page(title: title, subtitle: subtitle) {
            launcher
            USBScanView(usb: model.analyzer.usb)
            if s.running || s.stats.seen > 0 { counters }
            if !s.running && !s.cancelled, let last = s.last {
                if let coverage = last.coverage {
                    ForEach(coverage.notes, id: \.self) { note in
                        Label(note, systemImage: coverage.incomplete ? "exclamationmark.triangle" : "info.circle")
                            .foregroundStyle(coverage.incomplete ? Palette.rust : Palette.ink)
                    }
                } else {
                    Text("Run another scan to record which checks finished.")
                }
            }
            if let problem { Text(problem).foregroundStyle(Palette.rust) }

            let serious = s.findings.filter { $0.severity >= .medium }
            let notes = s.findings.filter { $0.severity < .medium }
            if !serious.isEmpty {
                SectionTitle(text: "Findings", detail: "Quarantine moves a file out of reach. Ignore remembers its fingerprint so it's never flagged again.")
                Ledger { ForEach(serious) { row($0) } }
            }
            if !notes.isEmpty {
                DisclosureGroup {
                    Ledger { ForEach(notes) { row($0) } }.padding(.top, 8)
                } label: {
                    Text("\(counted(notes.count, "note")): apps without a developer signature, test files and hacking tools")
                        .font(.display(15, .semibold))
                }
                .padding(.top, 6)
            }
        }
        .fileImporter(isPresented: $choosingFolder, allowedContentTypes: [.folder, .item]) { result in
            if case .success(let url) = result { s.start(.folder, folder: url) }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first, !s.running, !model.drill.running else { return false }
            s.start(.folder, folder: url)
            return true
        } isTargeted: { dropping = $0 }
    }

    private func row(_ f: Finding) -> some View {
        FindingRow(finding: f,
                   quarantine: { do { try model.quarantine.add(f); model.scanner.dismiss(f) } catch { problem = error.localizedDescription } },
                   ignore: { SettingsLock.shared.guarded("ignore a finding") { model.scanner.ignore(f) } })
    }

    private var launcher: some View {
        @Bindable var s = model.scanner
        return HStack(spacing: 24) {
            Button { s.running ? s.stop() : s.start(.quick) } label: {
                Seal(tone: .ink, size: 128, turning: s.running, fast: true) {
                    VStack(spacing: 2) {
                        Image(systemName: s.running ? "stop.fill" : "magnifyingglass").font(.system(size: 30, weight: .bold))
                        Text(s.running ? "Stop" : "Quick scan").font(.display(14, .semibold))
                    }
                }
            }
            .buttonStyle(.plain)
            .disabled(!s.running && model.drill.running)
            .help(s.running ? "Stop scanning" : model.drill.running ? "Once the fire drill finishes"
                  : "Scan Downloads, Desktop, your apps, startup folders and shared temp folders")

            VStack(alignment: .leading, spacing: 10) {
                Text("Drop any file or folder here to scan just that.").foregroundStyle(.secondary)
                HStack(spacing: 10) {
                    Button { s.start(.full) } label: { Label("Full scan", systemImage: "internaldrive.fill") }
                        .buttonStyle(.outlined)
                    Button { choosingFolder = true } label: { Label("Choose…", systemImage: "folder.fill") }
                        .buttonStyle(.outlined)
                }
                .controlSize(.large)
                .disabled(s.running || model.drill.running)
                Toggle("Include ClamAV", isOn: $s.includeClamAV.locked())
                    .toggleStyle(.switch).controlSize(.small).disabled(s.running)
                    .help("Adds ClamAV's signatures. Slower: ClamAV loads its whole database for every scan.")
                Toggle("Quick scan and update threat intel every day", isOn: Binding(
                    get: { model.dailyScan && model.dailyUpdate }, set: { model.dailyScan = $0; model.dailyUpdate = $0 }).locked())
                    .toggleStyle(.switch).controlSize(.small)
                Toggle("Open Deadfall at login", isOn: Binding(get: { model.openAtLogin }, set: { v in Task { await model.setOpenAtLogin(v) } }))
                    .toggleStyle(.switch).controlSize(.small)
                    .help("So daily scans and mic and camera alerts keep running after a restart")
            }
            Spacer(minLength: 0)
        }
        .padding(20)
        .panel(seed: 31, pressed: dropping)
    }

    private var counters: some View {
        let st = model.scanner.stats
        return LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 12)], spacing: 12) {
            StatTile(symbol: "folder.fill", tone: .ink, value: st.seen.grouped, title: "Walked", detail: "Every file looked at.")
            StatTile(symbol: "brain.fill", tone: .calm, value: st.remembered.grouped, title: "Remembered", detail: "Unchanged, skipped without reading.")
            StatTile(symbol: "number", tone: .ink, value: st.hashed.grouped, title: "Fingerprinted", detail: "New or changed since last time.")
            StatTile(symbol: "text.magnifyingglass", tone: .ink, value: st.scanned.grouped, title: "Rule-checked", detail: "Never seen by these rules before.")
            StatTile(symbol: "icloud.fill", tone: .calm, value: st.cloud.grouped, title: "In iCloud only", detail: "Skipped, never downloaded.")
        }
    }

    private var title: String {
        let s = model.scanner
        if s.running { return "Scanning…" }
        if s.cancelled { return "Scan stopped." }
        let serious = s.findings.filter { $0.severity >= .medium }.count
        if serious > 0 { return serious == 1 ? "One thing needs a look." : "\(spelled(serious)) things need a look." }
        if let last = s.last { return last.result + "." }
        return "Check the places malware lands."
    }

    private var subtitle: String? {
        let s = model.scanner
        if s.running { return s.stats.phase + "." }
        if s.cancelled { return "Any findings below are partial. Run the scan again to finish." }
        guard let last = s.last else { return "Check fingerprints and run available detection rules." }
        let secs = last.seconds < 10 ? String(format: "%.1f", last.seconds) : String(Int(last.seconds))
        return "\(last.kind.rawValue) finished \(last.date.relative), in \(secs) seconds."
    }
}

struct FindingRow: View {
    let finding: Finding
    var quarantine: () -> Void
    var ignore: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            SeverityMark(severity: finding.severity).padding(.top, 2)
            VStack(alignment: .leading, spacing: 4) {
                Text(finding.name).font(.display(15, .semibold))
                Text(finding.path).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Text("\(finding.severity.label) severity, found by \(finding.engine)").font(.caption).foregroundStyle(.tertiary)
                VTLookup(path: finding.path, sha: finding.sha256)
                MoreLookups(path: finding.path, sha: finding.sha256)
            }
            Spacer(minLength: 12)
            Button("Quarantine", action: quarantine).buttonStyle(.outlined)
            Menu {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: finding.path)]) }
                Button("Ignore this file from now on", action: ignore)
            } label: { Image(systemName: "ellipsis") }
                .menuStyle(.button).buttonStyle(.outlined).fixedSize()
        }
        .padding(.vertical, 12)
    }
}

/// "Check with VirusTotal": the legitimate way to see what Bitdefender, Norton, Kaspersky and others say.
struct VTLookup: View {
    let path: String
    var sha: String?

    private enum Phase { case idle, loading, waiting, unknown, done(VirusTotal.Report), failed(String) }
    @State private var phase = Phase.idle

    var body: some View {
        switch phase {
        case .idle:
            Button("Check with VirusTotal") { Task { await run() } }
                .buttonStyle(.link).font(.callout)
        case .loading:
            ProgressView().controlSize(.small)
        case .waiting:
            Label("Waiting for VirusTotal's limit…", systemImage: "hourglass").font(.callout).foregroundStyle(.secondary)
        case .unknown:
            Text("VirusTotal has never seen this file. That's common for new or personal files.").font(.callout).foregroundStyle(.secondary)
        case .failed(let m):
            Text(m).font(.callout).foregroundStyle(Palette.rust)
        case .done(let r):
            VTVerdicts(report: r)
        }
    }

    private func run() async {
        phase = .loading
        guard let h = await fingerprint(path, sha) else {
            phase = .failed("Couldn't read the file to fingerprint it."); return
        }
        do { phase = try await VirusTotal.lookup(h) { phase = $0 ? .waiting : .loading }.map { .done($0) } ?? .unknown }
        catch { phase = .failed(error.localizedDescription) }
    }
}

/// The SHA-256 a lookup sends: the one already known, or the file's. An app is judged by its main executable.
func fingerprint(_ path: String, _ sha: String?) async -> String? {
    if let sha { return sha }
    let p = path.hasSuffix(".app") ? (Bundle(path: path)?.executablePath ?? path) : path
    return await Task.detached { sha256(of: URL(fileURLWithPath: p)) }.value
}

/// "Check other sources": what the free services beside VirusTotal say, one line each (Lookups).
struct MoreLookups: View {
    let path: String
    var sha: String?
    @State private var answers: [Lookups.Answer]?
    @State private var busy = false

    var body: some View {
        if let answers {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(answers) { a in
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text("\(a.source): \(a.text)").font(.caption).foregroundStyle(Self.color(a.tone)).fixedSize(horizontal: false, vertical: true)
                        if let link = a.link { Link("Open", destination: link).font(.caption) }
                    }
                }
            }
            .padding(.top, 4)
        } else if busy {
            ProgressView().controlSize(.small)
        } else {
            Button("Check other sources") { Task { await run() } }
                .buttonStyle(.link).font(.callout)
                .help("Sends only the file's fingerprint to CIRCL, AlienVault OTX, and the services you've added keys for")
        }
    }

    static func color(_ t: Lookups.Tone) -> Color {
        switch t { case .bad, .failed: Palette.rust; case .notice, .good: Palette.ink; case .unknown: .secondary }
    }

    private func run() async {
        busy = true
        defer { busy = false }
        guard let h = await fingerprint(path, sha) else {
            answers = [Lookups.Answer(source: "Deadfall", tone: .failed, text: "Couldn't read the file to fingerprint it.")]; return
        }
        answers = await Lookups.check(h)
    }
}

/// How many engines flag a file, and what the well-known ones say.
struct VTVerdicts: View {
    let report: VirusTotal.Report
    var what = "file"

    var body: some View {
        let r = report
        VStack(alignment: .leading, spacing: 3) {
            Text(r.flagged == 0 ? "None of \(r.total) engines flag this \(what)." : "\(r.flagged) of \(r.total) engines flag this \(what).")
                .font(.callout.weight(.semibold)).foregroundStyle(r.flagged == 0 ? Palette.ink : Palette.rust)
            ForEach(r.verdicts, id: \.engine) { v in
                Text("\(v.engine): \(v.result ?? "clean")").font(.caption)
                    .foregroundStyle(v.result == nil ? Color.secondary : Palette.rust)
            }
            Link("Open the full report", destination: r.link).font(.caption)
        }
        .padding(.top, 4)
    }
}

private struct USBScanView: View {
    @Bindable var usb: USBScanner

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle("Scan USB drives when connected", isOn: $usb.enabled.locked()).toggleStyle(.switch)
            if let active = usb.active {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Checking \((active.path as NSString).lastPathComponent)…")
                    Button("Stop") { usb.stop() }.buttonStyle(.outlined)
                }
            }
            if !usb.results.isEmpty {
                ForEach(usb.results) { result in
                    DisclosureGroup(result.title) {
                        ForEach(result.details, id: \.self) { Text($0) }
                        ForEach(result.findings) { item in
                            Text(item.name + " • " + item.path).textSelection(.enabled)
                        }
                    }
                }
                Button("Clear USB results") { usb.clear() }.buttonStyle(.outlined)
            }
            if usb.enabled {
                Text("While Deadfall is open, new local volumes identified as external USB storage are checked with the normal scan limits. Wait for results before opening files. Nothing is blocked or moved automatically.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }.padding(14).panel(seed: 36)
    }
}
