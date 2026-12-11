import SwiftUI

/// Every part of an app in a list, and the chosen part's signature, program, libraries and entitlements beside it.
struct InspectorView: View {
    let url: URL
    @Environment(\.dismiss) private var dismiss
    @State private var root: Inspector.Part?
    @State private var selected: String?
    @State private var details: Inspector.Details?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(nsImage: NSWorkspace.shared.icon(forFile: url.path)).resizable().frame(width: 32, height: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text(url.lastPathComponent).font(.title3.bold())
                    Text(root.map { "\($0.all.count) parts with code" } ?? "Reading everything inside…").font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                if let app = Inspector.apparency {
                    Button("Open in Apparency") {
                        NSWorkspace.shared.open([url], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
                    }.buttonStyle(.outlined)
                }
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction).buttonStyle(.inked)
            }
            .padding(16)
            Divider()
            if let root {
                HSplitView {
                    // The app itself, then its parts one level open, so they show without a click.
                    List(selection: $selected) {
                        row(root)
                        OutlineGroup(root.children ?? [], children: \.children) { row($0) }
                    }
                    .scrollContentBackground(.hidden)
                    .frame(minWidth: 240, idealWidth: 290, maxWidth: 380)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 14) {
                            if let p = root.all.first(where: { $0.id == selected }) {
                                if let details { pane(p, details) } else { ProgressView().frame(maxWidth: .infinity).padding(40) }
                            }
                        }
                        .padding(20)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(minWidth: 480)
                }
            } else {
                ProgressView("Reading everything inside…").frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 940, minHeight: 640)
        .printed()
        .task {
            let u = url
            let r = await Task.detached { Inspector.tree(u) }.value
            root = r
            selected = r.id
        }
        .task(id: selected) {
            details = nil
            guard let p = root?.all.first(where: { $0.id == selected }) else { return }
            let top = p.id == root?.id
            details = await Task.detached {
                var d = Inspector.details(p)
                if top { d.gatekeeper = Analysis.gatekeeper(p.url) }
                return d
            }.value
        }
    }

    private func row(_ p: Inspector.Part) -> some View {
        HStack(spacing: 8) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: p.url.path)).resizable().frame(width: 18, height: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text(p.name).lineLimit(1).truncationMode(.middle)
                Text(p.kind).font(.caption).foregroundStyle(.secondary)
            }
        }
        .help(p.url.path)
        .tag(p.id)
    }

    @ViewBuilder private func pane(_ p: Inspector.Part, _ d: Inspector.Details) -> some View {
        let c = d.code
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(p.name).font(.display(20))
                Text(p.kind).foregroundStyle(.secondary)
                Text(p.url.path).font(.caption).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
            }
            Spacer()
            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([p.url]) }.buttonStyle(.outlined)
        }

        if !d.hijacks.isEmpty {
            SectionTitle(text: "Another program could slip code into it", detail: "Objective-See's dylib hijack check. macOS doesn't check who signed the libraries this part loads.")
            Ledger { ForEach(d.hijacks, id: \.self) { LedgerRow(symbol: "exclamationmark.triangle.fill", tone: .alarm, title: $0, value: "") } }
        }

        SectionTitle(text: "Signature")
        Ledger {
            LedgerRow(symbol: "signature", tone: c.signer.tone, title: c.signer.label, value: c.chain.joined(separator: " ← "))
            if let package = d.package { LedgerRow(symbol: "shippingbox.fill", tone: .ink, title: "Installer package", value: package) }
            if let g = d.gatekeeper {
                LedgerRow(symbol: g.accepted ? "checkmark.seal.fill" : "xmark.seal.fill", tone: g.accepted ? .calm : .alarm,
                          title: g.accepted ? "Gatekeeper lets it open" : "Gatekeeper won't open it without your say-so",
                          value: [g.source, g.origin].compactMap { $0 }.joined(separator: "\n"))
            }
            if c.signer.valid {
                facts([("Identifier", c.identifier), ("Team", c.team), ("Signed", c.signed?.formatted(date: .long, time: .shortened)), ("Code hash", c.cdhash)])
                flag(c.runtime, "Tamper protection (hardened runtime)")
                flag(d.libraryCheck, "Loads only libraries from Apple or the same developer")
                flag(d.sandboxed, "Sandboxed: kept to its own files unless you hand it more")
            }
        }

        if let m = d.macho {
            SectionTitle(text: "Program")
            Ledger {
                facts([("Built for", m.arches.joined(separator: ", ")), ("Needs macOS", m.minOS), ("Built with SDK", m.sdk)])
            }
            SectionTitle(text: "Libraries it loads, \(d.libraries.count)", detail: "Optional ones are marked. One that can't be found is in red.")
            Ledger {
                ForEach(Array(d.libraries.enumerated()), id: \.offset) { _, l in
                    HStack(spacing: 8) {
                        Text((l.name as NSString).lastPathComponent).foregroundStyle(l.path == nil ? Palette.rust : Palette.ink)
                        if l.weak { Text("optional").font(.caption).foregroundStyle(.secondary) }
                        Spacer(minLength: 8)
                        Text(l.path ?? l.name).font(.caption.monospaced()).fontDesign(.monospaced).foregroundStyle(.secondary).lineLimit(1).truncationMode(.head)
                    }
                    .padding(.vertical, 5)
                    .help(l.path ?? "Not found: \(l.name)")
                }
            }
        }

        if !c.entitlements.isEmpty {
            SectionTitle(text: "Entitlements, \(c.entitlements.count)", detail: "Powers written into its signature. The risky ones say so in plain words.")
            Ledger {
                ForEach(c.entitlements.keys.sorted(), id: \.self) { key in
                    let risk = Analysis.risky.first { $0.key == key }?.phrase
                    VStack(alignment: .leading, spacing: 2) {
                        Text(key).font(.callout.monospaced()).fontDesign(.monospaced).textSelection(.enabled)
                        Text(describe(c.entitlements[key] ?? "")).font(.caption.monospaced()).fontDesign(.monospaced).foregroundStyle(.secondary).textSelection(.enabled)
                        if let risk { Text(risk).font(.caption.weight(.semibold)).foregroundStyle(Palette.rust) }
                    }
                    .padding(.vertical, 5)
                }
            }
        }

        if !d.info.isEmpty {
            SectionTitle(text: "Info")
            Ledger { facts(d.info.map { ($0.0, Optional($0.1)) }) }
        }
    }

    @ViewBuilder private func facts(_ rows: [(String, String?)]) -> some View {
        ForEach(rows.filter { $0.1 != nil }, id: \.0) { k, v in
            HStack(alignment: .firstTextBaseline) {
                Text(k).foregroundStyle(.secondary).frame(width: 130, alignment: .leading)
                Text(v ?? "").textSelection(.enabled)
                Spacer(minLength: 0)
            }
            .padding(.vertical, 5)
        }
    }

    private func flag(_ on: Bool, _ what: String) -> some View {
        Label(what, systemImage: on ? "checkmark.circle.fill" : "xmark.circle")
            .foregroundStyle(on ? Palette.ink : Palette.slateInk).padding(.vertical, 4)
    }

    private func describe(_ v: Any) -> String {
        switch v {
        case let n as NSNumber where CFGetTypeID(n) == CFBooleanGetTypeID(): n.boolValue ? "yes" : "no"
        case let a as [Any]: a.map(describe).joined(separator: ", ")
        case let d as [String: Any]: d.keys.sorted().map { "\($0): \(describe(d[$0]!))" }.joined(separator: "; ")
        default: "\(v)"
        }
    }

}

extension Analysis.Signer {
    var tone: Tone {
        switch self {
        case .apple, .appStore, .developerID(true): .calm
        case .developerID(false), .development: .ink
        default: .alarm
        }
    }
}
