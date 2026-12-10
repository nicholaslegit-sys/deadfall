import SwiftUI
import UniformTypeIdentifiers

struct QuarantineView: View {
    @Environment(AppModel.self) private var model
    @State private var deleting: Quarantine.Item?
    @State private var problem: String?

    var body: some View {
        let q = model.quarantine
        Page(title: q.items.isEmpty ? "Quarantine is empty." : (q.items.count == 1 ? "One file is held." : "\(spelled(q.items.count)) files are held."),
             subtitle: "Held files are moved here with every permission removed, so they can't open or run.") {
            if let problem { Text(problem).foregroundStyle(Palette.flare) }
            if !q.items.isEmpty {
                Ledger {
                    ForEach(q.items) { item in
                        LedgerRow(symbol: "archivebox.fill", tint: Palette.pink, title: (item.original as NSString).lastPathComponent,
                                  value: "\(item.detection)\nFrom \(item.original), \(item.date.relative)") {
                            HStack {
                                Button("Restore") { SettingsLock.shared.guarded("restore a file from quarantine") { do { try q.restore(item) } catch { problem = error.localizedDescription } } }.buttonStyle(.glass)
                                Button("Delete…") { deleting = item }.buttonStyle(.glass)
                            }
                        }
                    }
                }
            }
        }
        .confirmationDialog("Delete \(deleting.map { ($0.original as NSString).lastPathComponent } ?? "file") permanently?",
                            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })) {
            Button("Delete permanently", role: .destructive) {
                if let d = deleting { SettingsLock.shared.guarded("delete a file from quarantine") { do { try q.delete(d) } catch { problem = error.localizedDescription } } }
            }
        } message: {
            Text("This can't be undone.")
        }
    }
}

struct DatabaseView: View {
    @Environment(AppModel.self) private var model
    static let look: [String: (symbol: String, color: Color)] = [
        "apple": ("apple.logo", Palette.blue), "community": ("person.3.fill", Palette.violet), "deadfall": ("scope", Palette.orange),
        "bazaar": ("ladybug.fill", Palette.pink), "clamav": ("shield.lefthalf.filled", Palette.lichen), "yours": ("person.crop.circle.badge.plus", Palette.cyan),
    ]
    @State private var bazaarKey = Secrets.get("malwarebazaar") ?? ""
    @State private var vtKey = Secrets.get("virustotal") ?? ""
    @State private var hash = ""
    @State private var hashName = ""
    @State private var note: String?
    @State private var importing = false

    var body: some View {
        let db = model.db
        Page(title: "\(db.totalSignatures.grouped) signatures, kept on this Mac.",
             subtitle: db.lastUpdated.map { "Updated \($0.relative). Rules are checked to compile before they replace the old set." }
                ?? "Not updated yet.") {
            HStack {
                Button(db.updating ? "Updating…" : "Update now") { Task { await db.updateAll() } }
                    .buttonStyle(.glassProminent).disabled(db.updating)
            }
            HStack(spacing: 18) {
                IconTile(symbol: "cylinder.split.1x2.fill", hue: .shield, size: 44)
                VStack(alignment: .leading, spacing: 3) {
                    Text("\(counted(model.scanner.memory.files, "file")) remembered in \(ByteCountFormatter.string(fromByteCount: Int64(model.scanner.memory.bytes), countStyle: .file))")
                        .font(.display(17, .semibold))
                    Text("Each file is kept as folder, name, size, modified time and its SHA-256. Unchanged files are never read again, a fingerprint cleared once is never rule-scanned twice, and VirusTotal answers are cached for a week so a repeat lookup costs no credits.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                Button("Recheck all") { Store.shared.forgetVerdicts(); note = "Every file gets a fresh rule scan next time. Fingerprints are kept." }
                    .buttonStyle(.glass).help("Keep fingerprints, but run every file through the rules again on the next scan.")
            }
            .padding(18)
            .glassEffect(.regular.tint(Hue.shield.a.opacity(0.08)), in: .rect(cornerRadius: 24))
            if !db.log.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(db.log, id: \.self) { Text($0).font(.callout).foregroundStyle(.secondary) }
                }
            }
            Ledger {
                ForEach(db.sources) { s in
                    let look = Self.look[s.id] ?? ("shield.fill", Palette.dusk)
                    LedgerRow(symbol: look.symbol, tint: s.missing == nil ? look.color : Palette.dusk, title: s.title,
                              value: s.detail + (s.missing.map { "\n\($0)." } ?? "")) {
                        VStack(alignment: .trailing, spacing: 2) {
                            Text(s.count.grouped).font(.title3.monospacedDigit())
                            if !s.version.isEmpty { Text(s.version).font(.caption).foregroundStyle(.secondary) }
                        }
                    }
                }
            }

            SectionTitle(text: "Keys", detail: "Stored in your login keychain. Lookups send file fingerprints only. Uploading a file to VirusTotal is a separate button on the Analyze page, and it asks first.")
            Ledger {
                LedgerRow(symbol: "key.fill", tint: Palette.pink, title: "MalwareBazaar Auth-Key",
                          value: "Free. Unlocks fresh malware hashes and full history for macOS families.") {
                    HStack {
                        SecureField("Auth-Key", text: $bazaarKey).frame(width: 200)
                        Button("Save") { SettingsLock.shared.guarded("save a key") { Secrets.set("malwarebazaar", bazaarKey); db.refresh(); note = "Saved. Update now to pull hashes." } }.buttonStyle(.glass)
                        Link("Get one", destination: URL(string: "https://auth.abuse.ch/")!)
                    }
                }
                LedgerRow(symbol: "key.fill", tint: Palette.blue, title: "VirusTotal API key",
                          value: "Free. Adds verdicts from Bitdefender, Norton, Kaspersky, ESET and 60 more to any file.") {
                    HStack {
                        SecureField("API key", text: $vtKey).frame(width: 200)
                        Button("Save") { SettingsLock.shared.guarded("save a key") { Secrets.set("virustotal", vtKey); note = "Saved." } }.buttonStyle(.glass)
                        Link("Get one", destination: URL(string: "https://www.virustotal.com/gui/join-us")!)
                    }
                }
            }

            SectionTitle(text: "Add your own", detail: "Your rules run alongside the rest on every scan.")
            HStack {
                Button("Import YARA rules…") { SettingsLock.shared.guarded("import rules") { importing = true } }.buttonStyle(.glass)
                Spacer()
            }
            HStack {
                TextField("SHA-256 of a file you know is bad", text: $hash).textFieldStyle(.roundedBorder)
                TextField("Name", text: $hashName).textFieldStyle(.roundedBorder).frame(width: 160)
                Button("Add hash") { note = db.addHash(hash, name: hashName); if note == "Added." { hash = ""; hashName = "" } }
                    .buttonStyle(.glass).disabled(hash.isEmpty)
            }
            if let note { Text(note).foregroundStyle(.secondary) }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { r in
            if case .success(let url) = r {
                let ok = url.startAccessingSecurityScopedResource()
                defer { if ok { url.stopAccessingSecurityScopedResource() } }
                note = db.importRules(from: url)
            }
        }
    }
}
