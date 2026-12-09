import AppKit

/// Clipper malware waits for you to copy a crypto address, then swaps in the attacker's so your payment goes to them.
/// This checks the clipboard's change counter ten times a second (free, no prompt) and reads the text only after it
/// changes. It keeps nothing but the last crypto address it saw.
@Observable @MainActor
final class ClipboardGuard {
    struct Swap: Identifiable {
        let id = UUID()
        let date = Date()
        let kind: String
        let copied: String?             // nil when the swap was too fast to see what you copied
        let replaced: String
    }

    var swaps: [Swap] = []
    let board: NSPasteboard
    /// macOS asks before an app reads the clipboard in the background; until you choose Allow, Deadfall doesn't read it.
    var allowed: Bool { board.accessBehavior == .alwaysAllow }
    private var count: Int
    private var last: (address: String, kind: String, at: Date)?
    private var timer: Timer?
    private var checked = Date()
    private var recheck = false

    init(_ board: NSPasteboard = .general, live: Bool = true) {
        self.board = board
        count = board.changeCount
        if live { timer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in Task { @MainActor in self?.tick() } } }
    }

    // ponytail: a different address copied by hand within 2 s reads as a swap. Clippers swap well inside that.
    func tick() {
        let c = board.changeCount, onTime = -checked.timeIntervalSinceNow < 0.3     // two changes only mean something if we looked 0.1 s ago
        checked = Date()
        guard c != count || recheck else { return }
        let changes = c - count
        count = c                                                       // counted even while not allowed, so allowing it later isn't a "double change"
        guard allowed else { return }
        // A copy is a clear, then a write, and only the clear bumps the counter: if we looked in between, look again.
        recheck = board.types?.isEmpty ?? true
        if recheck { return }                                           // keep the last address: a swap starts with a clear too
        guard let text = board.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let kind = Self.kind(of: text) else { last = nil; return }
        if changes >= 2 && onTime {
            record(Swap(kind: kind, copied: nil, replaced: text))       // a copy and a rewrite inside 0.1 s: too fast for a person
        } else if let l = last, l.kind == kind, l.address != text, -l.at.timeIntervalSinceNow < 2 {
            record(Swap(kind: kind, copied: l.address, replaced: text))
        }
        last = (text, kind, Date())
    }

    private func record(_ s: Swap) {
        swaps.insert(s, at: 0)
        if timer != nil { notify("A copied \(s.kind) address was swapped", "Something replaced the address you copied. Don't paste it" + (s.copied == nil ? "; copy it again from the original." : ". Deadfall can put yours back.")) }
    }

    func putBack(_ s: Swap) {
        guard let copied = s.copied else { return }
        board.clearContents()
        board.setString(copied, forType: .string)
        forget()
        swaps.removeAll { $0.id == s.id }
    }

    func dismiss(_ s: Swap) { swaps.removeAll { $0.id == s.id } }

    /// Skips whatever is on the clipboard now, so Deadfall's own writes aren't judged.
    func forget() { count = board.changeCount; last = nil; recheck = false }

    /// Makes macOS ask once, which lists Deadfall under Paste from Other Apps, then opens that page.
    func setUp() {
        if board.accessBehavior == .default { _ = board.string(forType: .string) }
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Pasteboard")!)
    }

    nonisolated static func kind(of text: String) -> String? {
        guard text.count <= 120 else { return nil }
        let b58 = "[1-9A-HJ-NP-Za-km-z]"
        let kinds = [("Bitcoin", "^(bc1[02-9ac-hj-np-z]{11,71}|[13]\(b58){25,34})$"),
                     ("Ethereum", "^0x[0-9a-fA-F]{40}$"),
                     ("Monero", "^[48][0-9AB]\(b58){93}$"),
                     ("Tron", "^T\(b58){33}$"),
                     ("Litecoin", "^(ltc1[02-9ac-hj-np-z]{11,71}|[LM]\(b58){26,33})$"),
                     ("Dogecoin", "^D[5-9A-HJ-NP-U]\(b58){32}$"),
                     ("Solana", "^\(b58){32,44}$")]
        let kind = kinds.first { text.range(of: $0.1, options: .regularExpression) != nil }?.0
        // Solana's shape is loose; real ones mix digits and both cases, which git hashes and long words don't.
        if kind == "Solana" && !(text.contains(where: \.isNumber) && text.contains(where: \.isUppercase) && text.contains(where: \.isLowercase)) { return nil }
        return kind
    }
}
