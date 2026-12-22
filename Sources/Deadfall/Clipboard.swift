import AppKit

/// Clipper malware waits for you to copy a crypto address, then swaps in the attacker's so your payment goes to them.
/// This checks the clipboard's change counter ten times a second (free, no prompt) and reads the text only after it
/// changes. It keeps only the last crypto address it saw, and a copied command it warned you about until you dismiss it.
@Observable @MainActor
final class ClipboardGuard {
    struct Swap: Identifiable {
        let id = UUID()
        let date = Date()
        let kind: String
        let copied: String?             // nil when the swap was too fast to see what you copied
        let replaced: String
    }

    /// A command copied from a browser or a chat or mail app that would install something if pasted into Terminal.
    struct Lure: Identifiable {
        let id = UUID()
        let date = Date()
        let app: String
        let text: String
        let why: String                 // finishes "a command that …"
    }

    var swaps: [Swap] = []
    var lures: [Lure] = []
    var scamWarning: String?
    /// The paste-into-Terminal guard. On unless you turn it off.
    var lureGuard = UserDefaults.standard.object(forKey: "lureGuard") as? Bool ?? true {
        didSet { UserDefaults.standard.set(lureGuard, forKey: "lureGuard") }
    }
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

    // Limit: a different address copied by hand within 2 s reads as a swap. Clippers swap well inside that.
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
        let text = board.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        // Judged where it was copied: whatever is in front a tenth of a second after the copy.
        if lureGuard, timer != nil, let app = NSWorkspace.shared.frontmostApplication, Self.copiedFrom(app.bundleIdentifier) {
            if let why = Self.lure(text) {
                catchLure(Lure(app: app.localizedName ?? "a browser", text: text, why: why))
            } else if let warning = ChangeReview.scam(text), scamWarning != warning {
                scamWarning = warning
                notify("Review copied instructions", warning, info: ["show": "realtime"])
            }
        }
        guard let kind = Self.kind(of: text) else { last = nil; return }
        if changes >= 2 && onTime {
            record(Swap(kind: kind, copied: nil, replaced: text))       // a copy and a rewrite inside 0.1 s: too fast for a person
        } else if let l = last, l.kind == kind, l.address != text, -l.at.timeIntervalSinceNow < 2 {
            record(Swap(kind: kind, copied: l.address, replaced: text))
        }
        last = (text, kind, Date())
    }

    private func record(_ s: Swap) {
        swaps.insert(s, at: 0)
        guard timer != nil, s.replaced != Drill.swapped else { return }        // the drill's made-up address, no one's wallet
        notify("A copied \(s.kind) address was swapped", "Something replaced the address you copied. Don't paste it" + (s.copied == nil ? "; copy it again from the original." : ". Deadfall can put yours back."))
        Telemetry.shared.caught("clipboard-swap")
    }

    func putBack(_ s: Swap) {
        guard let copied = s.copied else { return }
        board.clearContents()
        board.setString(copied, forType: .string)
        forget()
        swaps.removeAll { $0.id == s.id }
    }

    func dismiss(_ s: Swap) { swaps.removeAll { $0.id == s.id } }

    private func catchLure(_ l: Lure) {
        lures.insert(l, at: 0)
        notify("Don't paste that into Terminal", "You copied a command from \(l.app) that \(l.why)", category: "lure", info: ["lure": l.id.uuidString])
        Telemetry.shared.caught("paste-lure")
    }

    /// What a paste does after Make it harmless: zsh, the Mac's shell, runs a command called "#" that doesn't exist.
    /// Not "# " before each line: zsh reads # as a comment only with interactivecomments set, so a ; or $( ) later on
    /// the line would still run.
    nonisolated static let harmless = "# Deadfall made this harmless. The command you copied could install malware. Copy it again only if you trust where it came from"

    func makeHarmless(_ id: UUID) {
        guard let l = lures.first(where: { $0.id == id }) else { return }
        lures.removeAll { $0.id == id }
        guard board.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines) == l.text else { return }   // you copied something else since
        board.clearContents()
        board.setString(Self.harmless, forType: .string)
        forget()
        if timer != nil { notify("Made harmless", "Pasting now does nothing. Deadfall replaced the command you copied from \(l.app) with a note.") }
    }

    func keep(_ id: UUID) { lures.removeAll { $0.id == id } }

    /// Skips whatever is on the clipboard now, so Deadfall's own writes aren't judged.
    func forget() { count = board.changeCount; last = nil; recheck = false }

    /// Makes macOS ask once, which lists Deadfall under Paste from Other Apps, then opens that page.
    func setUp() {
        if board.accessBehavior == .default { _ = board.string(forType: .string) }
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Pasteboard")!)
    }

    /// Browsers, and chat and mail apps, by bundle ID prefix: where Terminal lures are copied from.
    nonisolated static let lureSources = ["com.apple.safari", "com.google.chrome", "org.mozilla.firefox", "com.microsoft.edgemac", "com.brave.browser",
                                          "company.thebrowser.", "com.operasoftware.", "com.vivaldi.", "org.chromium.", "com.kagi.", "app.zen-browser.",
                                          "com.apple.mail", "com.apple.mobilesms", "com.tinyspeck.slackmacgap", "com.hnc.discord", "ru.keepcoder.telegram",
                                          "org.telegram.", "net.whatsapp.", "desktop.whatsapp", "com.microsoft.teams", "com.microsoft.outlook",
                                          "com.readdle.smartemail", "us.zoom.", "org.whispersystems.signal", "com.facebook.archon", "com.mimestream.",
                                          "com.superhuman."]
    nonisolated static func copiedFrom(_ bundleID: String?) -> Bool {
        guard let id = bundleID?.lowercased() else { return false }
        return lureSources.contains { id.hasPrefix($0) }
    }

    /// Official installers, as deadfalld's Loader.official allows them: their one-liners fetch only this address.
    /// Deadfall's own, from its README, is one of them.
    nonisolated static func installer(_ url: String) -> Bool {
        ["https://raw.githubusercontent.com/nicholaslegit-sys/deadfall/main/install.sh",
         "https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh", "https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh",
         "https://sh.rustup.rs", "https://install.ohmyz.sh",
         "https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh", "https://bun.sh/install", "https://deno.land/install.sh"].contains(url)
            || url.range(of: #"^https://raw\.githubusercontent\.com/nvm-sh/nvm/v[0-9]+\.[0-9]+\.[0-9]+/install\.sh$"#, options: .regularExpression) != nil
    }

    /// curl's long options an official one-liner uses. Keep in step with `Loader.plainLong` in deadfalld.
    nonisolated static let plainLong: Set<String> = ["--fail", "--silent", "--show-error", "--location", "--proto", "--tlsv1.2", "--tlsv1.3", "--compressed",
                                                     "--progress-bar", "--quiet", "--https-only", "--no-verbose", "--fail-with-body"]

    /// A command that decodes text, piped into a shell: base64 -D, openssl base64 -d, openssl enc -d -a, xxd -r. By the
    /// words around each pipe rather than one pattern over the text, which copied text could make crawl.
    /// Keep in step with `Loader.decodes` in deadfalld.
    nonisolated static func decodedIntoShell(_ t: String, _ shell: String) -> Bool {
        let parts = t.components(separatedBy: "|")
        return parts.indices.dropLast().contains { i in
            let cmd = (parts[i].components(separatedBy: CharacterSet(charactersIn: ";&(")).last ?? "").split(separator: " ")
                .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "'\"")) }
            guard let tool = cmd.first.map({ ($0 as NSString).lastPathComponent.lowercased() }) else { return false }
            let w = cmd.dropFirst()
            let decodes = switch tool {
            case "base64": w.contains { ["-d", "-D", "--decode"].contains($0) }
            case "openssl": w.contains("-d") && w.contains { ["base64", "-base64", "-a", "-A", "enc"].contains($0) }
            case "xxd": w.contains { $0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("r") }
            default: false
            }
            return decodes && parts[i + 1].range(of: #"^\s*(\(\s*)?"# + shell, options: [.regularExpression, .caseInsensitive]) != nil
        }
    }

    /// Why copied text looks like a Terminal lure, finishing "a command that …", or nil.
    nonisolated static func lure(_ text: String) -> String? {
        guard text.count < 20_000 else { return nil }
        let t = text.replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
        func has(_ p: String) -> Bool { t.range(of: p, options: [.regularExpression, .caseInsensitive]) != nil }
        func all(_ p: String) -> [String] {
            guard let re = try? NSRegularExpression(pattern: p, options: .caseInsensitive) else { return [] }
            return re.matches(in: t, range: NSRange(t.startIndex..., in: t)).compactMap { Range($0.range(at: 1), in: t).map { String(t[$0]) } }
        }
        // What each curl or wget fetches: official only when its words are plain flags and one official address. Not -K-,
        // which reads more addresses from what's piped in, nor -x or -k: as deadfalld's Loader.Fetch decides it.
        let fetches = all(#"(\b(?:curl|wget|nscurl)\b[^|;&)]*)"#).map { $0.split(separator: " ").map { $0.trimmingCharacters(in: CharacterSet(charactersIn: "'\"")) } }
        let official = !fetches.isEmpty && fetches.allSatisfy { w in
            let short = w.first == "wget" ? "qnv" : w.first == "curl" ? "fsSLqv#" : ""
            let plain = w.dropFirst().allSatisfy { f in
                !f.hasPrefix("-") || (f.hasPrefix("--") ? Self.plainLong.contains(f) : f.count > 1 && f.dropFirst().allSatisfy(short.contains))
            }
            let rest = w.dropFirst().filter { !$0.isEmpty && !$0.hasPrefix("-") && $0 != "=https" }
            return plain && rest.count == 1 && installer(rest[0])
        }
        // Where it downloads from, by name: GitHub addresses with their account, since anyone can have one there.
        let places = all(#"https?://([^\s"'`)|;]+)"#).compactMap { u -> String? in
            let parts = u.split(separator: "/")
            guard let host = parts.first else { return nil }
            return ["raw.githubusercontent.com", "github.com", "gist.githubusercontent.com"].contains(host.lowercased()) && parts.count > 1 ? "\(host)/\(parts[1])" : String(host)
        }
        let from = places.isEmpty ? "" : " from " + ListFormatter.localizedString(byJoining: places.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } })
        let homebrew = has(#"homebrew|brew\.sh|/install/HEAD/install\.sh"#) && !places.contains("raw.githubusercontent.com/Homebrew")
            ? " It looks like Homebrew's installer, but Homebrew's comes only from raw.githubusercontent.com/Homebrew." : ""
        // python, perl and ruby only when they read the program from the pipe: not python3 -m json.tool or perl -pe.
        let shell = #"(sudo\s+(-\S+\s+)*)?(\S*/)?((ba|z|da|k)?sh\b|osascript\b|(python3?|perl|ruby)(\s+-[A-Za-z]+)*(\s+-)?\s*($|[;&|)]))"#
        // Piped in, even through a subshell that waits first; or handed over as text: bash -c "$(curl …)", eval, source, <<<.
        if !official && (has(#"\b(curl|wget|nscurl)\b[^|;&]*\|\s*(\(\s*[^()|]*;\s*)?("# + shell + ")")
                         || has(#"(\b((ba|z)?sh|eval|source)|(^|[;&|(]\s*)\.)\s+(-c\s+)?(<<<\s*)?["']?(\$\(|<\(|`)\s*(curl|wget|nscurl)\b"#)) {
            return "downloads a script\(from) and runs it.\(homebrew)"
        }
        if !official && has(#"\b(curl|wget|nscurl)\b"#) && has(#"\bchmod\s+(-\w+\s+)*([ugoa]*\+[rwXst]*x[rwxXst]*|[0-7]*[1357][0-7]*)\b"#) {
            return "downloads a program\(from) and makes it runnable."
        }
        if has(#"base64\s+(-d|--decode)\b[^|]*\|\s*("# + shell + ")") || has(#"\becho\s+["']?[A-Za-z0-9+/=]{80,}"#) || decodedIntoShell(t, shell) {
            return "runs hidden code decoded from base64."
        }
        if has(#"\bxattr\s+(-[a-z]+\s+)*(-[a-z]*c[a-z]*\b|-[a-z]*d[a-z]*\s+com\.apple\.quarantine)"#) {
            return "removes the mark macOS uses to check downloaded apps before they open."
        }
        if has(#"\bosascript\b.*do shell script"#) { return "runs shell commands through AppleScript." }
        if !official && has(#"\bsudo\s+(-\S+\s+)*(\S*/)?(curl|wget|nscurl)\b|(^|[;&|]\s*)(\S*/)?(curl|wget|nscurl)\b.*\bsudo\b"#) { return "downloads something\(from) with administrator rights.\(homebrew)" }
        return nil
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
