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
            if let problem { Text(problem).foregroundStyle(Palette.rust) }
            if !q.items.isEmpty {
                Ledger {
                    ForEach(q.items) { item in
                        LedgerRow(symbol: "archivebox.fill", tone: .ink, title: (item.original as NSString).lastPathComponent,
                                  value: "\(item.detection)\nFrom \(item.original), \(item.date.relative)") {
                            HStack {
                                Button("Restore") { SettingsLock.shared.guarded("restore a file from quarantine") { do { try q.restore(item) } catch { problem = error.localizedDescription } } }.buttonStyle(.outlined)
                                Button("Delete…") { deleting = item }.buttonStyle(.outlined)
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
    static let symbols = ["apple": "apple.logo", "community": "person.3.fill", "deadfall": "scope", "bazaar": "ladybug.fill",
                          "clamav": "shield.lefthalf.filled", "yours": "person.crop.circle.badge.plus"]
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
                    .buttonStyle(.inked).disabled(db.updating)
            }
            HStack(spacing: 18) {
                IconTile(symbol: "cylinder.split.1x2.fill", tone: .ink, size: 44)
                VStack(alignment: .leading, spacing: 3) {
                    Text("\(counted(model.scanner.memory.files, "file")) remembered in \(ByteCountFormatter.string(fromByteCount: Int64(model.scanner.memory.bytes), countStyle: .file))")
                        .font(.display(17, .semibold))
                    Text("Each file is kept as folder, name, size, modified time and its SHA-256. Unchanged files are never read again, a fingerprint cleared once is never rule-scanned twice, and VirusTotal answers are cached for a week so a repeat lookup costs no credits.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                Button("Recheck all") { Store.shared.forgetVerdicts(); note = "Every file gets a fresh rule scan next time. Fingerprints are kept." }
                    .buttonStyle(.outlined).help("Keep fingerprints, but run every file through the rules again on the next scan.")
            }
            .padding(18)
            .panel()
            if !db.log.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(db.log, id: \.self) { Text($0).font(.callout).foregroundStyle(.secondary) }
                }
            }
            Ledger {
                ForEach(db.sources) { s in
                    LedgerRow(symbol: Self.symbols[s.id] ?? "shield.fill", tone: s.missing == nil ? .ink : .calm, title: s.title,
                              value: s.detail + (s.missing.map { "\n\($0)." } ?? "")) {
                        VStack(alignment: .trailing, spacing: 2) {
                            Text(s.count.grouped).font(.title3.monospacedDigit())
                            if !s.version.isEmpty { Text(s.version).font(.caption).foregroundStyle(.secondary) }
                        }
                    }
                }
            }

            IntelSection(attack: db.attack, exploited: db.exploited, rules: model.protection.incidents.map(\.rule), updating: db.updating)

            SectionTitle(text: "Keys", detail: "Each is free: make an account, then copy its key here. Keys stay in your login keychain. Lookups send a file's fingerprint only, and only when you press Check. Uploading a file to VirusTotal is a separate button on the Analyze page, and it asks first.")
            Ledger {
                KeyRow(title: "abuse.ch Auth-Key", detail: "Malware hashes from MalwareBazaar and ThreatFox, and lookups on MalwareBazaar, ThreatFox and URLhaus.",
                       account: "malwarebazaar", placeholder: "Auth-Key", signup: "https://auth.abuse.ch/") { db.refresh(); note = "Saved. Update now to pull hashes." }
                KeyRow(title: "VirusTotal API key", detail: "Adds verdicts from Bitdefender, Norton, Kaspersky, ESET and 60 more to any file.",
                       account: "virustotal", placeholder: "API key", signup: "https://www.virustotal.com/gui/join-us") { note = "Saved." }
                KeyRow(title: "MetaDefender API key", detail: "OPSWAT's multi-engine verdicts on any file, a second opinion beside VirusTotal's.",
                       account: "metadefender", placeholder: "API key", signup: "https://metadefender.opswat.com/") { note = "Saved." }
                KeyRow(title: "AlienVault OTX key", detail: "Optional: OTX answers without one, from the threat reports its community shares. A key raises its limits.",
                       account: "otx", placeholder: "OTX key", signup: "https://otx.alienvault.com/") { note = "Saved." }
            }
            Text("No key needed: Apple XProtect, YARA-Forge, MITRE ATT&CK, CISA's catalog of exploited bugs, CIRCL hashlookup and AlienVault OTX.")
                .font(.callout).foregroundStyle(.secondary)

            SectionTitle(text: "Add your own", detail: "Your rules run alongside the rest on every scan.")
            HStack {
                Button("Import YARA rules…") { SettingsLock.shared.guarded("import rules") { importing = true } }.buttonStyle(.outlined)
                Spacer()
            }
            HStack {
                TextField("SHA-256 of a file you know is bad", text: $hash).textFieldStyle(.roundedBorder)
                TextField("Name", text: $hashName).textFieldStyle(.roundedBorder).frame(width: 160)
                Button("Add hash") { note = db.addHash(hash, name: hashName); if note == "Added." { hash = ""; hashName = "" } }
                    .buttonStyle(.outlined).disabled(hash.isEmpty)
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

/// A free service's key: pasted, checked for stray characters, and kept in your login keychain. Read once when the
/// page opens: a @State's starting value is worked out again on every redraw, and each read is a trip to the keychain.
struct KeyRow: View {
    let title: String, detail: String, account: String, placeholder: String, signup: String
    var saved: () -> Void
    @State private var value = ""
    @State private var problem: String?

    var body: some View {
        LedgerRow(symbol: "key.fill", tone: .ink, title: title, value: detail + (problem.map { "\n\($0)" } ?? "")) {
            HStack {
                SecureField(placeholder, text: $value).frame(width: 200)
                Button("Save") {
                    SettingsLock.shared.guarded("save a key") {
                        let key = value.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard Self.plausible(key) else { problem = "That has characters no key has. Copy it again."; return }
                        Secrets.set(account, key)
                        problem = nil
                        saved()
                    }
                }.buttonStyle(.outlined)
                if let url = URL(string: signup) { Link("Get one", destination: url) }
            }
        }
        .task { value = Secrets.get(account) ?? "" }
    }

    /// Keys are letters, digits and a little punctuation; empty clears it. A line break would end up in a request header.
    nonisolated static func plausible(_ key: String) -> Bool { key.allSatisfy { $0.isASCII && !$0.isWhitespace && !$0.isNewline && $0 != ":" } }
}

/// Who attacks Macs, and how: ATT&CK's macOS techniques against what the helper watches for, the groups documented
/// using Mac malware, and the Apple bugs attackers have used, with the weaknesses (CWEs) behind them.
private struct IntelSection: View {
    let attack: Intel.Attack?
    let exploited: Intel.Exploited?
    let rules: [String]
    let updating: Bool
    enum Tab: String, CaseIterable { case techniques = "Techniques", groups = "Groups", bugs = "Exploited bugs" }
    @State private var tab = Tab.techniques

    var body: some View {
        SectionTitle(text: "Who attacks Macs, and how", detail: "From MITRE ATT&CK and CISA's catalog of exploited vulnerabilities, fetched with Update now. Free, no key, and nothing about you is sent.")
        Picker("Show", selection: $tab) { ForEach(Tab.allCases, id: \.self) { Text($0.rawValue) } }
            .pickerStyle(.segmented).labelsHidden().frame(maxWidth: 440)
        switch tab {
        case .techniques: techniques
        case .groups: groups
        case .bugs: bugs
        }
    }

    private var notYet: some View {
        Text(updating ? "Fetching it now…" : "Not fetched yet. Press Update now at the top of the page.").foregroundStyle(.secondary)
    }

    @ViewBuilder private var techniques: some View {
        if let a = attack {
            let covered = Intel.covered(a), seen = Intel.seen(rules, in: a)
            HStack(alignment: .top, spacing: 18) {
                StatTile(symbol: "square.grid.3x3.fill", tone: .ink, value: a.techniques.count.grouped, title: "Mac techniques",
                         detail: "Ways in, and what attackers do once in, in ATT&CK \(a.version).")
                StatTile(symbol: "scope", tone: .calm, value: covered.count.grouped, title: "Caught as they happen",
                         detail: "By the real-time helper's rules. Known malware is caught by its signature whatever it does.")
                StatTile(symbol: "ladybug.fill", tone: .ink, value: a.malware.count.grouped, title: "Mac malware", detail: "Families ATT&CK documents on Macs.")
                StatTile(symbol: "exclamationmark.triangle.fill", tone: seen.isEmpty ? .calm : .alarm, value: seen.count.grouped, title: "Seen on this Mac",
                         detail: "Techniques behind Deadfall's catches here.")
            }
            if !seen.isEmpty {
                Ledger {
                    ForEach(seen.prefix(8), id: \.technique.id) { s in
                        LedgerRow(symbol: "exclamationmark.triangle.fill", tone: .alarm, title: s.technique.name,
                                  value: "\(s.technique.id) · \(counted(s.count, "catch", "catches")) on this Mac") { Self.link(technique: s.technique.id) }
                    }
                }
            }
            Ledger {
                ForEach(a.tactics.filter { t in a.techniques.contains { $0.tactics.contains(t.id) } }, id: \.id) { t in
                    let all = a.techniques.filter { $0.tactics.contains(t.id) }
                    let mine = all.filter { covered.contains($0.id) }
                    LedgerRow(symbol: mine.isEmpty ? "circle.dashed" : "scope", tone: mine.isEmpty ? .calm : .ink, title: t.name,
                              value: mine.isEmpty ? "None watched for as it happens." : "Watches for " + mine.map(\.name).joined(separator: ", ") + ".") {
                        Text("\(mine.count) of \(all.count)").font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
            }
            Link("ATT&CK's macOS matrix", destination: URL(string: "https://attack.mitre.org/matrices/enterprise/macos/")!).font(.callout)
        } else { notYet }
    }

    @ViewBuilder private var groups: some View {
        if let a = attack {
            Text("\(spelled(a.groups.count)) groups are documented using malware made for Macs, or techniques only Macs have.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Ledger {
                ForEach(a.groups.prefix(8)) { g in
                    LedgerRow(symbol: "person.2.fill", tone: .ink, title: g.name + (g.aliases.isEmpty ? "" : " (\(g.aliases.prefix(3).joined(separator: ", ")))"),
                              value: g.about + "\nOn Macs: " + g.uses.joined(separator: ", ")) { Self.link(group: g.id) }
                }
                if a.groups.count > 8 {
                    MoreRows(items: Array(a.groups.dropFirst(8))) { g in Text("\(g.name): \(g.uses.joined(separator: ", "))") }
                }
            }
            Text("Mac malware in ATT&CK: " + a.malware.joined(separator: ", ") + ".").font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        } else { notYet }
    }

    @ViewBuilder private var bugs: some View {
        if let e = exploited {
            let recent = Intel.added(e.apple, since: Calendar.current.date(byAdding: .year, value: -1, to: .now) ?? .now)
            let ransom = e.apple.filter(\.ransomware).count
            HStack(alignment: .top, spacing: 18) {
                StatTile(symbol: "apple.logo", tone: .alarm, value: e.apple.count.grouped, title: "Apple bugs exploited",
                         detail: "Used in real attacks, per CISA: \(e.apple.count) of the \(e.total.grouped) it lists.")
                StatTile(symbol: "calendar", tone: .ink, value: recent.grouped, title: "In the past year", detail: "Added to the catalog in the last 12 months.")
                StatTile(symbol: "lock.trianglebadge.exclamationmark.fill", tone: ransom > 0 ? .alarm : .calm, value: ransom.grouped, title: "Used by ransomware",
                         detail: "Known to be part of ransomware campaigns.")
            }
            Text("The weaknesses behind them (CWE)").font(.headline).padding(.top, 4)
            Ledger {
                ForEach(Intel.weaknesses(e.apple).prefix(8), id: \.cwe) { w in
                    LedgerRow(symbol: "ant.fill", tone: .ink, title: Intel.cweNames[w.cwe] ?? w.cwe, value: w.cwe) {
                        HStack(spacing: 10) {
                            Text(counted(w.count, "bug")).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                            if let n = Int(w.cwe.dropFirst(4)), let url = URL(string: "https://cwe.mitre.org/data/definitions/\(n).html") { Link("CWE", destination: url) }
                        }
                    }
                }
            }
            Text("The latest").font(.headline).padding(.top, 4)
            Ledger {
                ForEach(e.apple.prefix(5)) { b in
                    LedgerRow(symbol: "exclamationmark.shield.fill", tone: .alarm, title: b.name, value: "\(b.cve) · \(b.product) · added \(b.added)") {
                        if b.cve.wholeMatch(of: #/CVE-\d{4}-\d{4,}/#) != nil, let url = URL(string: "https://nvd.nist.gov/vuln/detail/\(b.cve)") { Link("Details", destination: url) }
                    }
                }
            }
            HStack {
                Text("Each has a fix from Apple: CISA lists a bug only once there is one. Keeping macOS and Safari up to date is what protects you.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Button("Open Software Update") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.Software-Update-Settings.extension") { NSWorkspace.shared.open(url) }
                }.buttonStyle(.outlined)
            }
        } else { notYet }
    }

    @ViewBuilder private static func link(technique id: String) -> some View {
        if id.wholeMatch(of: #/T\d{4}(\.\d{3})?/#) != nil, let url = URL(string: "https://attack.mitre.org/techniques/" + id.replacing(".", with: "/") + "/") {
            Link("ATT&CK", destination: url)
        }
    }

    @ViewBuilder private static func link(group id: String) -> some View {
        if id.wholeMatch(of: #/G\d{4}/#) != nil, let url = URL(string: "https://attack.mitre.org/groups/\(id)/") { Link("ATT&CK", destination: url) }
    }
}
