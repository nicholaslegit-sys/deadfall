import SwiftUI

struct OverviewView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                hero.printIn(0)
                snares.printIn(2)
                if !model.audits.wallets.isEmpty { wallets.printIn(3) }
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 14)], spacing: 14) { tiles }.printIn(4)
            }
            .frame(maxWidth: 920, alignment: .leading)
            .padding(.horizontal, 28)
            .padding(.vertical, 24)
            .frame(maxWidth: .infinity)
        }
    }

    // MARK: Hero

    private var status: (tone: Tone, symbol: String) {
        let p = model.protection
        if !p.open.isEmpty { return (.alarm, "exclamationmark.shield.fill") }
        switch p.state {
        case .on:
            if p.warning != nil || p.monitorMode == .unknown { return (.alarm, "exclamationmark.shield.fill") }
            if p.monitorMode == .learning || p.monitorMode == .alert { return (.ink, "bell.fill") }
            return (.ink, "checkmark.shield.fill")
        case .needsAccess, .starting: return (.ink, "eye.slash.fill")
        case .failed: return (.alarm, "xmark.shield.fill")
        case .off: return (.calm, "shield.lefthalf.filled")
        }
    }

    /// Centered, the way a home screen should feel: the state of this Mac, then the one thing to do about it.
    private var hero: some View {
        VStack(spacing: 14) {
            Seal(tone: status.tone, size: 176) {
                Image(systemName: status.symbol).font(.system(size: 64, weight: .bold)).symbolEffect(.pulse, isActive: !model.protection.open.isEmpty)
            }
            .padding(.bottom, 6)
            .accessibilityHidden(true)
            Text(headline).font(.display(32)).tracking(-0.6).multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                .foregroundStyle(status.tone == .alarm ? Palette.rust : Palette.ink)
                .offRegister(2)
                .accessibilityAddTraits(.isHeader)
            Text(subline).font(.title3).foregroundStyle(.secondary).multilineTextAlignment(.center)
                .frame(maxWidth: 600).fixedSize(horizontal: false, vertical: true)
            actions.padding(.top, 8)
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 40)
        .padding(.bottom, 12)
    }

    private var headline: String {
        let p = model.protection
        if let i = p.open.first { return i.waiting() + "." }
        switch p.state {
        case .on: return p.monitorHeadline
        case .needsAccess: return "The snares are set, but blind."
        case .starting: return "Setting the snares…"
        case .failed: return "The helper stopped."
        case .off: return "Real-time protection is off."
        }
    }

    private var subline: String {
        let p = model.protection
        if let i = p.open.first {
            return "\(i.title). Deadfall froze it \(i.date.relative). Decide whether it ends or carries on."
        }
        switch p.state {
        case .on: return [p.warning, p.monitorMode.detail].compactMap { $0 }.joined(separator: " ")
        case .needsAccess: return "The helper needs Full Disk Access before it can see who touches them."
        case .starting: return "The helper is starting up."
        case .failed(let m): return m
        case .off: return Protection.misplaced() ?? "Turn it on to lay \(p.enabledDecoys.filter(\.placeable).count) decoy password files and wallets where infostealers look, and freeze anything that touches them."
        }
    }

    @ViewBuilder private var actions: some View {
        let p = model.protection
        HStack(spacing: 10) {
            if !p.open.isEmpty {
                Button("Review what was caught") { model.selection = .realtime }.buttonStyle(.alarm)
            } else if p.state == .off {
                Button { Task { await p.turnOn() } } label: { Label("Turn on protection", systemImage: "bolt.fill") }
                    .buttonStyle(.inked).disabled(p.busy || Protection.misplaced() != nil)
            } else if p.state == .needsAccess {
                Button("Grant Full Disk Access") { model.selection = .realtime; p.openFullDiskAccess() }.buttonStyle(.inked)
            }
            Button { model.scanner.start(.quick); model.selection = .scan } label: {
                Label(model.scanner.running ? "Scanning…" : "Quick scan", systemImage: "magnifyingglass")
            }
            .buttonStyle(.outlined).disabled(model.scanner.running || model.drill.running)
        }
        .controlSize(.large)
    }

    // MARK: Snares

    private var snares: some View {
        let p = model.protection
        let baits = (p.state == .off ? p.enabledDecoys.filter(\.placeable) : p.activeDecoys).map { TripwireView.Bait(label: $0.label, symbol: $0.symbol) }
        let trips = TripwireView.trips(p.open, decoys: p.decoys)
        let tripped: Incident? = p.open.first
        let mode: TripwireView.Mode = tripped != nil ? .tripped : p.state == .on ? .armed : p.state == .off ? .packed : .blind
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Tripwire").font(.display(19, .bold)).accessibilityAddTraits(.isHeader)
                Spacer()
                if tripped != nil { ClearCatchesButton().controlSize(.small) }
                Stamp(mode == .armed ? p.monitorMode.label : mode == .packed ? "Packed away" : tripped.map { $0.tookBait ? "Tripped" : "Frozen" } ?? "Blind",
                      tone: tripped != nil ? .alarm : mode == .armed ? .ink : .calm)
            }
            TripwireView(baits: baits, trips: trips, mode: mode)
                .id(["\(mode)"] + trips.map { "\($0.label)\($0.hits)" })     // a new catch snaps the wire again
        }
        .padding(18)
        .panel(seed: 21)
    }

    // MARK: Wallet apps

    /// Each wallet app, checked file by file against its signature. A swapped copy is the one thing here worth shouting about.
    private var wallets: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("Wallet apps").font(.display(19, .bold)).accessibilityAddTraits(.isHeader)
                Spacer()
                Text(model.audits.checkingWallets ? "Checking again…" : model.audits.walletsChecked.map { "Checked \($0.formatted(.relative(presentation: .named)))" } ?? "")
                    .font(.caption).foregroundStyle(.secondary)
                Button("Check again") { Task { await model.audits.checkWallets() } }.buttonStyle(.outlined).disabled(model.audits.checkingWallets)
            }
            ForEach(model.audits.wallets) { w in
                HStack(alignment: .top, spacing: 12) {
                    IconTile(symbol: w.level == .good ? "checkmark.seal.fill" : w.level == .warn ? "exclamationmark" : "xmark.octagon.fill",
                             tone: w.level == .good ? .calm : w.level == .warn ? .ink : .alarm, size: 30)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(w.headline).font(.headline).foregroundStyle(w.level == .bad ? Palette.rust : .primary).fixedSize(horizontal: false, vertical: true)
                        Text(w.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Button("Analyze") { model.analyzing = URL(fileURLWithPath: w.path); model.selection = .analyze }.buttonStyle(.outlined)
                }
            }
        }
        .padding(18)
        .panel(model.audits.wallets.contains { $0.level == .bad } ? .alarm : .ink, seed: 22)
    }

    // MARK: Tiles

    @ViewBuilder private var tiles: some View {
        let s = model.scanner, db = model.db, a = model.audits, p = model.protection
        let checking = a.checks.isEmpty
        let exposed = a.listeners.filter(\.exposed).count
        let concerning = a.startup.filter { !$0.concerns.isEmpty }.count
        let sources = db.sources.filter { $0.count > 0 }.count

        StatTile(symbol: "magnifyingglass", tone: .ink,
                 value: s.running ? "Scanning" : s.last.map { $0.result } ?? "No scans yet",
                 title: "Last scan",
                 detail: s.running ? s.stats.phase : s.last.map { "\($0.kind.rawValue) \($0.date.relative), \(counted($0.files, "file")) in \(seconds($0.seconds))" } ?? "Run a quick scan to start.") {
            open(.scan)
        }
        StatTile(symbol: "books.vertical.fill", tone: .ink, value: db.totalSignatures.grouped, title: "Signatures",
                 detail: "From \(counted(sources, "source"))" + (db.lastUpdated.map { ", updated \($0.relative)" } ?? "")) {
            Button { Task { await db.updateAll() } } label: { Image(systemName: "arrow.clockwise") }
                .buttonStyle(.outlined).disabled(db.updating).help("Update now")
        }
        StatTile(symbol: "cylinder.split.1x2.fill", tone: .ink, value: counted(s.memory.files, "file"), title: "File memory",
                 detail: "Remembered in \(ByteCountFormatter.string(fromByteCount: Int64(s.memory.bytes), countStyle: .file)). Unchanged files are never read twice.") {
            open(.database)
        }
        StatTile(symbol: "lock.fill", tone: a.score.passing == a.score.total ? .calm : .ink,
                 value: checking ? "Checking…" : "\(a.score.passing) of \(a.score.total)", title: "Hardening",
                 detail: checking ? "Reading this Mac's settings." : a.score.passing == a.score.total ? "Every protection is on." : "\(counted(a.score.total - a.score.passing, "protection")) off.") {
            open(.hardening)
        }
        StatTile(symbol: "antenna.radiowaves.left.and.right", tone: .ink,
                 value: a.loading && a.listeners.isEmpty ? "Checking…" : exposed == 0 ? "Closed" : "\(exposed) open", title: "Network",
                 detail: exposed == 0 ? "Nothing accepts connections from your network." : "\(counted(exposed, "program")) reachable from your Wi-Fi.") {
            open(.network)
        }
        StatTile(symbol: "power", tone: .ink,
                 value: a.startup.isEmpty ? "Checking…" : concerning == 0 ? "All clear" : "\(concerning) to check", title: "Startup items",
                 detail: a.startup.isEmpty ? "Reading launch items." : concerning == 0 ? "All \(a.startup.count) check out." : "\(concerning) of \(a.startup.count) need a look.") {
            open(.startup)
        }
        let pv = model.privacy
        let listening = pv.recording.map(\.name) + (pv.cameras.isEmpty ? [] : ["a camera"])
        let flagged = a.grants.filter { $0.flag != nil }.count
        StatTile(symbol: "eye.fill", tone: .ink,
                 value: pv.concerns > 0 ? "\(pv.concerns) unsigned" : flagged > 0 ? "\(flagged) to check" : listening.isEmpty ? "Quiet" : "In use", title: "Mic, camera & keys",
                 detail: listening.isEmpty ? (flagged > 0 ? (flagged == 1 ? "One permission needs a look." : "\(flagged) permissions need a look.") : "Nothing is recording. \(counted(pv.keyboard.count, "program")) can see key presses.")
                                           : "In use by \(listening.joined(separator: ", ")).") {
            open(.privacy)
        }
        StatTile(symbol: "arrow.down.circle.fill", tone: p.watchDownloads ? .ink : .calm, value: p.watchDownloads ? "On" : "Off", title: "Download watch",
                 detail: p.watchDownloads ? "New downloads are checked as they land." : "New downloads wait for your next scan.") {
            Toggle("Download watch", isOn: Binding(get: { p.watchDownloads }, set: { p.watchDownloads = $0 }).locked())
                .labelsHidden().toggleStyle(.switch).controlSize(.small)
        }
    }

    private func open(_ item: SidebarItem) -> some View {
        Button { model.selection = item } label: { Image(systemName: "chevron.right") }
            .buttonStyle(.outlined).help("Open \(item.title)")
    }

    private func seconds(_ s: Double) -> String { s < 10 ? String(format: "%.1f s", s) : "\(Int(s)) s" }
}
