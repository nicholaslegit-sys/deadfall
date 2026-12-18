import SwiftUI
import AppKit

// MARK: - What each catch means

/// For every rule the helper raises: which layer caught it, what the program was about to do, and how to recover.
/// The self-test fails if a rule the helper knows (`deadfalld --rules`) has no entry here.
enum Storyline {
    struct Step: Hashable {
        let text: String
        var link: SidebarItem? = nil
    }
    struct Rule {
        let layer: String
        let outcome: String
        let steps: [Step]
    }

    private static let scan = Step(text: "Run a full scan, and quarantine anything it finds", link: .scan)
    private static let startup = Step(text: "Check your startup items for anything you don't recognize", link: .startup)
    private static let quarantined = Step(text: "Check that Quarantine holds what the scan set aside", link: .quarantine)
    private static let passwords = Step(text: "Change your passwords, starting with your email and your bank")
    private static let loginPassword = Step(text: "Change your Mac login password in System Settings, Users & Groups")
    private static let crypto = Step(text: "Move any crypto to a new wallet with a new recovery phrase")
    private static let theft = [
        Step(text: "From another trusted device, revoke active sessions in each affected account"), passwords,
        Step(text: "Sign out other devices from your Apple Account, Google and other important accounts"), crypto, startup, scan,
    ]
    private static let backdoor = [startup, scan, quarantined, loginPassword]
    private static let pasted = [Step(text: "If you didn't just paste a command from a website or a message, end it"), startup, scan, passwords]
    private static let behavior = "Behavior rule"
    private static let backups = Step(text: "Check Time Machine still backs up, and verify the latest backup", link: .hardening)

    static let rules: [String: Rule] = [
        "decoy": Rule(layer: "Tripwire decoy", outcome: "It was sweeping for passwords, keys and wallets. Next it would have gone for your real ones and sent them to someone else.", steps: theft),
        "browser-credentials": Rule(layer: "Browser store guard", outcome: "It could have sent your browser passwords and cookies to someone else, who could then sign in to your accounts as you.", steps: theft),
        "browser-key": Rule(layer: behavior, outcome: "It could have unlocked every password and cookie your browser saved, and sent them to someone else.", steps: theft),
        "archive-upload": Rule(layer: behavior, outcome: "It could have finished sending a packed archive of your files to someone else.", steps: theft),
        "notes-grab": Rule(layer: "Browser store guard", outcome: "It could have copied everything in your notes, including any passwords or codes kept there, and sent it to someone else.",
                           steps: [Step(text: "Change any passwords, recovery codes or keys you keep in Notes"), startup, scan]),
        "guarded-file": Rule(layer: "Guarded file", outcome: "It could have copied a file you guarded and sent it to someone else.", steps: [
            Step(text: "Change the passwords and keys kept in what it read"), crypto,
            Step(text: "If it was Telegram, end other sessions in Telegram, Settings, Devices"), startup, scan]),
        "fake-password-prompt": Rule(layer: behavior, outcome: "It could have captured your login password, then used it to open your keychain and every password in it.",
                                     steps: [loginPassword, passwords, crypto, startup, scan]),
        "password-check": Rule(layer: behavior, outcome: "It could have confirmed the password it captured works, then used it to open your keychain.",
                               steps: [loginPassword, passwords, startup, scan]),
        "finder-file-grab": Rule(layer: behavior, outcome: "It could have gathered your documents in one place and sent them to someone else.",
                                 steps: [Step(text: "Change any passwords or keys kept in your documents"), startup, scan]),
        "ransomware": Rule(layer: "Ransomware guard", outcome: "It could have encrypted your documents, photos, music and iCloud Drive, then asked for money to give them back.", steps: [
            Step(text: "Don't pay. Keep your backup drive unplugged until a scan comes back clean"),
            Step(text: "Restore the files it scrambled from your backup"), scan, startup]),
        "crypto-miner": Rule(layer: behavior, outcome: "It could have kept your processor busy mining cryptocurrency for someone else, draining your battery and slowing the Mac.",
                             steps: [startup, scan, Step(text: "Over the next day, watch Activity Monitor for a program keeping your processor busy")]),
        "hidden-home-binary": Rule(layer: behavior, outcome: "It could have kept a backdoor running from your home folder or a shared one, for someone else to control this Mac through.", steps: backdoor),
        "unsigned-temp": Rule(layer: behavior, outcome: "It could have run code nobody vouches for, from a folder any program can drop files into.", steps: backdoor),
        "pipe-to-shell": Rule(layer: behavior, outcome: "It could have run whatever the downloaded script contained, with all your permissions.", steps: pasted),
        "terminal-killed": Rule(layer: behavior, outcome: "It could have hidden what a pasted command did by closing the window it ran in.", steps: pasted),
        "gatekeeper-off": Rule(layer: behavior, outcome: "It could have let any app run without macOS checking it first.",
                               steps: [Step(text: "Turn Gatekeeper back on", link: .hardening), scan, startup]),
        "gatekeeper-override": Rule(layer: "Gatekeeper watch", outcome: "An app macOS couldn't check could have run without anyone noticing.",
                                    steps: [Step(text: "If you're not sure about the app you opened, analyze it", link: .analyze), scan, startup]),
        "persistence": Rule(layer: "Startup watch", outcome: "It could have started again every time you log in, even after you quit it or restart.",
                            steps: [Step(text: "Remove the new startup item if you don't know it", link: .startup), scan, quarantined]),
        "xprotect": Rule(layer: "Apple XProtect", outcome: "Malware Apple already knows about could have kept running.", steps: [scan, quarantined, startup, passwords]),
        "new-user": Rule(layer: "Account watch", outcome: "Someone could have kept a hidden account to sign in to this Mac later.", steps: [
            Step(text: "If you didn't create the account, delete it in System Settings, Users & Groups"), loginPassword, startup, scan]),
        "screen-sharing": Rule(layer: "Screen sharing watch", outcome: "Someone could have watched or controlled your screen without you knowing.", steps: [
            Step(text: "If you didn't expect it, turn off Screen Sharing and Remote Management in System Settings, General, Sharing"), loginPassword, startup, scan]),
        "tamper": Rule(layer: "Tamper protection", outcome: "It could have switched Deadfall off, so nothing would catch what it did next.",
                       steps: [Step(text: "Check real-time protection is still on", link: .realtime), startup, scan]),
        "first-run": Rule(layer: "First-run check", outcome: "A program nobody vouches for could have run with all your permissions, before anything had checked it.",
                          steps: [Step(text: "If you're not sure where it came from, analyze it before letting it run", link: .analyze), scan, startup]),
        "disk-image-script": Rule(layer: "First-run check", outcome: "The script on the disk image could have installed malware while looking like an installer step.",
                                  steps: [Step(text: "Eject the disk image and move it to the Trash if you don't trust where it came from"), scan, startup, passwords]),
        "loader": Rule(layer: "Loader-chain freeze", outcome: "It could have run whatever it downloaded, with all your permissions, before anything could check it.", steps: pasted),
        "backup-wipe": Rule(layer: "Backup guard", outcome: "It could have deleted your backups first, so you couldn't undo what came next, such as encrypting your files.", steps: [
            Step(text: "Don't plug in or unlock your backup disk until a scan comes back clean"), backups, scan, startup]),
        "permission": Rule(layer: "Permission watch", outcome: "An app with this permission could read your files, watch your screen or type for you without asking again.", steps: [
            Step(text: "Check which apps hold powerful permissions, and take back any you didn't give", link: .privacy), scan, startup]),
        "startup-changed": Rule(layer: "Startup watch", outcome: "It could have run again at every login, in every new Terminal window, or whenever you use Git or an AI tool, even after you quit it.", steps: [
            Step(text: "Remove the change if you don't know it", link: .startup), scan, passwords]),
        "backdoor-access": Rule(layer: "Access watch", outcome: "Someone could have logged in to this Mac, or used administrator rights, without your password.", steps: [
            Step(text: "Remove the change if you don't know it", link: .startup), loginPassword, scan]),
        "traffic-hijack": Rule(layer: "Network watch", outcome: "It could have read or changed what you send and receive online, passwords included.", steps: [
            Step(text: "Remove the change if you don't know it", link: .startup), passwords, scan]),
        "reverse-shell": Rule(layer: behavior, outcome: "Someone on another computer could have typed commands on this Mac, with all your permissions.", steps: backdoor),
        "script-editor": Rule(layer: behavior, outcome: "It could have downloaded and run a stealer the moment you pressed Run.", steps: [
            Step(text: "If a website or a message gave you that script, end it"), startup, scan, passwords]),
        "wallet-changed": Rule(layer: "Wallet app check", outcome: "A changed wallet app could show the wrong address or send your recovery phrase to someone else.", steps: [
            Step(text: "Don't open the wallet app or type your recovery phrase into it"),
            Step(text: "Delete the app and download it again from its maker's own website"), crypto, scan]),
    ]

    static func layer(_ i: Incident) -> String { rules[i.rule]?.layer ?? "Real-time protection" }

    /// A name as shown: a control or bidi character (a newline, U+202E) is written out, so it can't add a line or reverse text.
    static func shown(_ s: String) -> String {
        s.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? "\\u{" + String($0.value, radix: 16) + "}" : String($0) }.joined()
    }

    static func steps(_ i: Incident) -> [Step] { rules[i.rule]?.steps ?? [startup, scan] }

    /// What it was about to do. For a guarded file, said for the file it went for.
    static func outcome(_ i: Incident) -> String {
        if i.rule == "guarded-file", let g = GuardedFile.builtIn.first(where: { i.target.hasPrefix($0.path) }) {
            switch g.id {
            case "keychain": return "It could have copied your login keychain, where macOS keeps your saved passwords, and tried to unlock it."
            case "notes": return "It could have read your Notes database, everything you wrote in Apple Notes, and sent it to someone else."
            case "telegram", "telegram-mac": return "It could have copied your Telegram session and read your chats as you, with no code needed."
            default: return "It could have copied your \(g.label) and emptied it."
            }
        }
        return rules[i.rule]?.outcome ?? "It could have gone on to do more harm."
    }

    /// Deadfall's own alerts, such as something pausing its event stream: about Deadfall, not a program it caught.
    static func own(_ i: Incident) -> Bool { i.rule == "tamper" && i.pid == 0 }

    /// The chain as recorded or, for a catch from before Deadfall kept one, the program caught on its own.
    static func chain(_ i: Incident) -> [ChainNode] {
        if let c = i.chain, !c.isEmpty { return c }
        if own(i) { return [] }
        return [ChainNode(pid: i.pid, name: i.exe.isEmpty ? "Unknown program" : shown((i.exe as NSString).lastPathComponent), exe: i.exe,
                          signer: i.platform ? "apple" : i.team.isEmpty ? nil : i.team)]
    }

    /// The most drawn in a row. Past that the middle folds into "+N", like the tripwire's cap: the start and the catch matter most.
    static let cap = 5
    static func collapse<T>(_ items: [T]) -> (head: [T], hidden: [T], tail: [T]) {
        items.count <= cap ? (items, [], []) : (Array(items.prefix(2)), Array(items.dropFirst(2).dropLast(2)), Array(items.suffix(2)))
    }

    static func signer(_ s: String?) -> String {
        switch s ?? "unknown" {
        case "apple": "Signed by Apple"
        case "adhoc": "Ad-hoc signed, with no developer behind it"
        case "self-signed": "Self-signed, which anyone can do"
        case "unsigned": "Not signed"
        case "gone": "Its file was already deleted"
        case "unknown": "Signer not recorded"
        case let team: "Signed by developer team \(team)"
        }
    }

    /// One plain sentence under the chain: what it did and what Deadfall did about it.
    static func explanation(_ i: Incident, resolution: String?) -> String {
        let name = chain(i).last?.name ?? "It"
        let did = i.did.map { "\(name) \($0)." } ?? i.detail
        let after: String
        switch resolution ?? "" {
        case "resumed": after = "You let it continue, so go through the steps below."
        case "ended", "auto-ended": after = "Deadfall froze it on the spot and it was ended."
        default:
            after = i.frozen ? "Deadfall froze it on the spot, before it could go further."
                : i.action == "ended" ? "Deadfall ended it on the spot."
                : "Deadfall only alerted you and didn't stop it, so go through the steps below."
        }
        return did + " " + after + (i.responsible.map { " macOS counts it as started by \($0.name)." } ?? "") + loose(i, resolution: resolution)
    }

    /// What it had set loose, frozen with it, and the files it was packing, locked: where they stand after your decision.
    static func loose(_ i: Incident, resolution: String?) -> String {
        let letGo = resolution == "resumed"
        var s = ""
        if let f = i.family, !f.isEmpty {
            let names = Set(f.map { shown(($0.exe as NSString).lastPathComponent) }).sorted().formatted()
            s += " It had already set \(names) loose" + (letGo ? ", which continued with it." : ", frozen along with it.")
        }
        if let h = i.held, !h.isEmpty {
            let one = h.count == 1, paths = h.map(\.path).formatted()
            s += letGo ? " \(one ? "The file" : "The files") it was packing \(one ? "was" : "were") given back: \(paths)."
                        : " Deadfall locked \(one ? "a file" : "files") it had just made and was about to send, so only an administrator can open \(one ? "it" : "them"): \(paths)."
        }
        return s
    }

    /// The chain as a numbered list, for Telegram and Obsidian. Empty for catches from before Deadfall kept one.
    /// Names and paths only: arguments can hold a password masking missed, and these leave the Mac.
    static func text(_ i: Incident) -> String {
        guard let chain = i.chain, !chain.isEmpty else { return "" }
        var lines = chain.enumerated().map { k, n in
            var line = "\(k + 1). \(n.name), process \(n.pid). \(signer(n.signer))."
            if let f = n.from { line += " Downloaded from \(f)." }
            return line + (k == chain.count - 1 ? " (caught here)" : "")
        }
        if let r = i.responsible { lines.append("On behalf of \(r.name), process \(r.pid).") }
        if let d = i.did { lines.append("What it did: \(d).") }
        return lines.joined(separator: "\n")
    }
}

// MARK: - The catch, told as a story

/// A catch from the Real-time page: what Deadfall did and when, the programs that led to it, what it was about to do,
/// and a recovery checklist that remembers what you've done.
struct CatchView: View {
    let incident: Incident
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private var related: [String] {
        let events = model.protection.incidents.prefix(500).filter { $0.id != incident.id && $0.rule != incident.rule }
        var signals = events.map { ActivityReview.Signal(path: $0.exe, time: $0.date, label: $0.title) }
        for item in model.audits.history where !item.listening {
            for date in [item.first, item.last] {
                signals.append(.init(path: item.path, time: date, label: "Connection to \(item.what)"))
            }
        }
        return ActivityReview.nearby(path: incident.exe, time: incident.date, signals: signals)
    }

    var body: some View {
        let i = incident, p = model.protection, resolution = p.resolutions[i.id]
        let status = i.status(resolution)
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top, spacing: 14) {
                    SeverityMark(severity: i.level)
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Stamp(status, tone: i.frozen || i.action == "ended" ? .alarm : .ink)
                            Text("\(i.date.formatted(date: .abbreviated, time: .shortened)), caught by \(Storyline.layer(i).lowercased())")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                        Text(i.title).font(.display(24)).tracking(-0.4).fixedSize(horizontal: false, vertical: true)
                            .offRegister(1.5).accessibilityAddTraits(.isHeader)
                        Text(i.detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 12)
                    VStack(alignment: .trailing, spacing: 6) {
                        if p.open.contains(where: { $0.id == i.id }) {
                            Button("End it") { Task { await p.resolve(i, end: true) } }.buttonStyle(.alarm)
                            Button("Let it continue") { Task { await p.resolve(i, end: false) } }.buttonStyle(.outlined)
                            if p.asksToRemember(i) {
                                Text(Protection.rememberNote).font(.caption).foregroundStyle(.secondary)
                                    .multilineTextAlignment(.trailing).frame(maxWidth: 220, alignment: .trailing)
                            }
                        }
                        Button("Done") { dismiss() }.buttonStyle(.outlined).keyboardShortcut(.cancelAction)
                    }
                }

                Card { StoryChain(incident: i, resolution: resolution) }
                let nearby = related
                if !nearby.isEmpty {
                    SectionTitle(text: "Related activity", detail: "Same executable path within two minutes of this catch. These observations may involve different processes and cannot confirm data theft.")
                    ForEach(Array(nearby.prefix(6)), id: \.self) { event in
                        Label(event, systemImage: "clock")
                    }
                }
                Button("Open identity and file recovery") { go(.safety) }.buttonStyle(.outlined)

                SectionTitle(text: "What to do now", detail: "Tick each step off as you go. Deadfall remembers them for this catch.")
                Ledger {
                    ForEach(Array(Storyline.steps(i).enumerated()), id: \.offset) { k, step in
                        HStack(spacing: 12) {
                            Toggle(step.text, isOn: Binding(get: { p.recovery[i.id, default: []].contains(k) },
                                                            set: { on in p.recovery[i.id, default: []].removeAll { $0 == k }; if on { p.recovery[i.id, default: []].append(k) } }))
                                .toggleStyle(.checkbox)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 8)
                            if let link = step.link { Button("Open \(link.title)") { go(link) }.buttonStyle(.outlined) }
                        }
                        .padding(.vertical, 9)
                    }
                }
            }
            .padding(24)
        }
        .frame(width: 900)
        .frame(minHeight: 460, idealHeight: 700)          // scrolls in a short window
        .printed()
    }

    private func go(_ link: SidebarItem) {
        // The app it opened, ready on the Analyze page
        if link == .analyze, FileManager.default.fileExists(atPath: incident.target) {
            model.analyzing = URL(fileURLWithPath: TrustedApp.owner(of: incident.target))
        }
        model.selection = link
        dismiss()
    }
}

extension HorizontalAlignment {
    private enum Caught: AlignmentID { static func defaultValue(in d: ViewDimensions) -> CGFloat { d[HorizontalAlignment.center] } }
    /// The program caught, so what Deadfall did hangs right under it.
    fileprivate static let caught = HorizontalAlignment(Caught.self)
}

private extension View {
    @ViewBuilder func caughtGuide(_ on: Bool) -> some View {
        if on { alignmentGuide(.caught) { $0[HorizontalAlignment.center] } } else { self }
    }
}

/// The programs that led to a catch, left to right, the one caught marked. Under it, what Deadfall did, and a dashed
/// arrow to what would have happened otherwise. Shown in the catch view.
struct StoryChain: View {
    let incident: Incident
    var resolution: String? = nil

    private enum Piece { case node(ChainNode), more([ChainNode]) }

    var body: some View {
        let i = incident
        let (head, hidden, tail) = Storyline.collapse(Storyline.chain(i))
        let pieces: [Piece] = head.map(Piece.node) + (hidden.isEmpty ? [] : [.more(hidden)]) + tail.map(Piece.node)
        let stopped = resolution != "resumed" && (i.frozen || i.action == "ended" || resolution == "ended" || resolution == "auto-ended")
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .caught, spacing: 0) {
                if !pieces.isEmpty {
                    HStack(alignment: .top, spacing: 0) {
                        ForEach(pieces.indices, id: \.self) { k in
                            if k > 0 {
                                Image(systemName: "arrow.right").font(.system(size: 13, weight: .heavy)).foregroundStyle(Palette.ink)
                                    .frame(width: 22, height: 52)
                                    .printIn(2 * k + 1)
                            }
                            switch pieces[k] {
                            case .node(let n): NodeView(node: n, caught: k == pieces.count - 1).caughtGuide(k == pieces.count - 1).printIn(2 * k + 2)
                            case .more(let ns): MoreChip(nodes: ns).printIn(2 * k + 2)
                            }
                        }
                    }
                    Rectangle().fill(Palette.ink).frame(width: 2, height: 18)
                }
                HStack(spacing: 8) {
                    VStack(spacing: 6) {
                        Image(systemName: stopped ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                            .font(.system(size: 22, weight: .semibold)).foregroundStyle((stopped ? Tone.ink : .alarm).glyph)
                            .frame(width: 52, height: 52)
                            .background {
                                CutCircle(seed: 3).fill(Palette.slate).offset(x: 3, y: 3)
                                CutCircle(seed: 4).fill((stopped ? Tone.ink : .alarm).face)
                            }
                        Text(stopped ? "Stopped here" : resolution == "resumed" ? "Frozen, then you let it go" : "Alerted")
                            .font(.caption.weight(.semibold)).multilineTextAlignment(.center)
                    }
                    .frame(width: 80)
                    .caughtGuide(true)
                    .printIn(2 * pieces.count + 2)
                    HStack(spacing: 0) {
                        DashLine().stroke(Palette.rust, style: StrokeStyle(lineWidth: 2, dash: [5, 4])).frame(height: 2)
                        Image(systemName: "arrowtriangle.right.fill").font(.system(size: 9)).foregroundStyle(Palette.rust)
                    }
                    .frame(width: 44)
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "shield.slash.fill").font(.system(size: 24)).foregroundStyle(Palette.rust)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(stopped ? "If Deadfall hadn't stepped in" : "What it could do next").font(.headline)
                            Text(Storyline.outcome(i)).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(12)
                    .frame(width: 260, alignment: .leading)
                    .printIn(2 * pieces.count + 4)
                    .background(Palette.paper, in: .rect(cornerRadius: 4))
                    .overlay { RoundedRectangle(cornerRadius: 4).strokeBorder(Palette.rust, style: StrokeStyle(lineWidth: 2, dash: [6, 4])) }
                }
            }
            Text(Storyline.explanation(i, resolution: resolution)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if i.chain == nil && !Storyline.own(i) {
                Text("This catch is from before Deadfall recorded what led to it, so only the program caught is shown.")
                    .font(.caption).foregroundStyle(.tertiary)
            }
        }
    }
}

private struct DashLine: Shape {
    func path(in r: CGRect) -> Path { Path { $0.move(to: CGPoint(x: 0, y: r.midY)); $0.addLine(to: CGPoint(x: r.maxX, y: r.midY)) } }
}

/// One program: its app's icon (or a symbol), its name, and its details on click.
private struct NodeView: View {
    let node: ChainNode
    let caught: Bool
    @State private var showing = false

    var body: some View {
        VStack(spacing: 6) {
            NodeIcon(exe: node.exe, gone: node.gone == true)
                .frame(width: 52, height: 52)
                .overlay { Circle().strokeBorder(caught ? Palette.rust : Palette.ink, lineWidth: caught ? 3 : 2) }
            Text(node.name).font(.caption.weight(.semibold)).lineLimit(1).truncationMode(.middle)
            if caught {
                Stamp("Caught here", tone: .alarm)
            }
        }
        .frame(width: 80)
        .contentShape(Rectangle())
        .onTapGesture { showing.toggle() }
        .help(node.exe.isEmpty ? node.name : node.exe)
        .popover(isPresented: $showing, arrowEdge: .bottom) { NodeDetail(node: node) }
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(node.name + (caught ? ", caught here" : ""))
        .accessibilityAction { showing = true }
    }
}

private struct NodeIcon: View {
    let image: NSImage?
    let symbol: String

    init(exe: String, gone: Bool) {
        let owner = TrustedApp.owner(of: exe), fm = FileManager.default
        image = owner.hasSuffix(".app") && fm.fileExists(atPath: owner) ? NSWorkspace.shared.icon(forFile: owner) : nil
        let name = (exe as NSString).lastPathComponent
        symbol = gone || exe.isEmpty || !fm.fileExists(atPath: exe) ? "questionmark"
            : name == "launchd" ? "gearshape.2.fill"
            : ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "login"].contains(name) ? "terminal.fill" : "gearshape.fill"
    }

    var body: some View {
        ZStack {
            Circle().fill(Palette.paperDeep)
            if let image { Image(nsImage: image).resizable().frame(width: 34, height: 34) }
            else { Image(systemName: symbol).font(.system(size: 20, weight: .semibold)).foregroundStyle(Palette.ink) }
        }
    }
}

/// A program's details: path, how it was started, who signed it, when, and where it came from.
private struct NodeDetail: View {
    let node: ChainNode
    /// The address it says it came from at once, and the Mac's own download record once that's looked up off the main thread.
    @State private var origin: String?

    init(node: ChainNode) {
        self.node = node
        _origin = State(initialValue: node.from.map { "From \($0)." })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(node.name).font(.headline)
            row("Program", node.exe.isEmpty ? "Not recorded" : node.exe)
            if let a = node.args, !a.isEmpty { row("Started as", a.joined(separator: " ")) }
            row("Signature", Storyline.signer(node.signer))
            if let d = node.started.flatMap({ ISO8601DateFormatter().date(from: $0) }) { row("Running since", d.formatted(date: .abbreviated, time: .standard)) }
            row("Where it came from", origin ?? "Not downloaded, or no record of it.")
            if node.gone == true { Text("It had already exited when it was caught.").font(.caption).foregroundStyle(.secondary) }
            Text("A program can change how it says it was started and where its file says it came from, so treat these as clues.")
                .font(.caption).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true)
        }
        .textSelection(.enabled)
        .padding(14)
        .frame(width: 400, alignment: .leading)
        .task {
            guard let q = node.quarantine else { return }
            let from = node.from
            origin = await Task.detached { Analysis.origin(q, whereFrom: from) }.value      // runs sqlite3
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(k).font(.caption).foregroundStyle(.secondary)
            Text(v).font(.callout).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// The middle of a long chain, folded. Its list is plain rows, built as they scroll into view.
private struct MoreChip: View {
    let nodes: [ChainNode]
    @State private var showing = false

    var body: some View {
        VStack(spacing: 6) {
            Text("+\(nodes.count)").font(.system(size: 15, weight: .bold)).monospacedDigit()
                .frame(width: 52, height: 52)
                .background { Circle().fill(Palette.paperDeep) }
                .overlay { Circle().strokeBorder(Palette.ink, style: StrokeStyle(lineWidth: 2, dash: [3, 3])) }
            Text("more").font(.caption).foregroundStyle(.secondary)
        }
        .frame(width: 80)
        .contentShape(Rectangle())
        .onTapGesture { showing.toggle() }
        .popover(isPresented: $showing, arrowEdge: .bottom) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(nodes, id: \.pid) { n in
                        VStack(alignment: .leading, spacing: 1) {
                            Text("\(n.name), process \(n.pid)").font(.callout.weight(.semibold))
                            Text(n.exe).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        }
                    }
                }
                .padding(12)
            }
            .frame(width: 320, height: min(CGFloat(nodes.count) * 40 + 24, 320))
        }
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel("\(nodes.count) more: " + nodes.map(\.name).joined(separator: ", "))
    }
}
