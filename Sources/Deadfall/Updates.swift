import SwiftUI
import AppKit
import CryptoKit

/// CHANGELOG.md, which the app carries and every GitHub release's notes repeat: versions, each with its changes under a
/// badge for their kind. `.github/scripts/changelog.mjs check` keeps it in this shape.
enum Changelog {
    enum Kind: String, CaseIterable {
        case added = "Added", improved = "Improved", fixed = "Fixed", removed = "Removed", security = "Security"
        /// The icon each line starts with in CHANGELOG.md.
        var icon: String {
            switch self { case .added: "✚"; case .improved: "▲"; case .fixed: "✔"; case .removed: "✖"; case .security: "⚑" }
        }
        var symbol: String {
            switch self { case .added: "plus"; case .improved: "arrow.up"; case .fixed: "checkmark"; case .removed: "minus"; case .security: "lock.fill" }
        }
        /// The badge colours on GitHub, so the app and the release notes match.
        var color: Color {
            switch self {
            case .added: Palette.rgb(0x2F7D4F); case .improved: Palette.rgb(0x4F6D7A); case .fixed: Palette.rgb(0x2E5E99)
            case .removed: Palette.rgb(0xB23A2E); case .security: Palette.rgb(0xB7791F)
            }
        }
    }
    struct Change: Hashable { let kind: Kind, text: String }
    struct Release: Identifiable, Equatable { let version: String; var changes: [Change]; var id: String { version } }

    /// Every version in `md` with its changes. Text before the first "## " (a release's notes) is a version named "".
    nonisolated static func parse(_ md: String) -> [Release] {
        var out: [Release] = [], kind: Kind?, comment = false
        // Notes edited on GitHub's website come with Windows line endings.
        for line in md.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n") {
            if comment { comment = !line.contains("-->"); continue }
            if line.hasPrefix("<!--") { comment = !line.contains("-->"); continue }
            if line.hasPrefix("## ") {
                out.append(Release(version: String(line.dropFirst(3).prefix { $0 != " " }), changes: []))
                kind = nil
            } else if line.hasPrefix("!["), let k = Kind(rawValue: String(line.dropFirst(2).prefix { $0 != "]" })) {
                if out.isEmpty { out.append(Release(version: "", changes: [])) }
                kind = k
            } else if line.hasPrefix("- "), let k = kind {
                var text = line.dropFirst(2)
                if text.hasPrefix(k.icon) { text = text.dropFirst(k.icon.count) }
                out[out.count - 1].changes.append(Change(kind: k, text: text.trimmingCharacters(in: .whitespaces)))
            }
        }
        return out.filter { !$0.changes.isEmpty }
    }

    /// The released versions this app carries, newest first. Unreleased, in a build from main, isn't one.
    nonisolated static var bundled: [Release] {
        let md = Bundle.main.url(forResource: "CHANGELOG", withExtension: "md").flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        return parse(md).filter { $0.version.first?.isNumber == true }
    }

    nonisolated static func newer(_ a: String, than b: String) -> Bool { a.compare(b, options: .numeric) == .orderedDescending }
}

/// What's new after an update, and, if you say yes once, a daily look for a newer release on GitHub. Nothing installs
/// until you press Update; then the package is checked against the release's checksums, again as root, and installed.
@Observable @MainActor
final class Updates {
    static let shared = Updates()

    struct Latest: Equatable { let version: String, changes: [Changelog.Change] }
    enum Shown: Equatable { case whatsNew([Changelog.Release]), ask, available(Latest) }
    /// `later`: GitHub couldn't be asked right now, so it doesn't count as the day's check.
    struct Problem: LocalizedError { let errorDescription: String?; var later = false }

    /// nil until you answer.
    var daily: Bool? = UserDefaults.standard.object(forKey: "updates.daily") as? Bool {
        didSet { UserDefaults.standard.set(daily, forKey: "updates.daily") }
    }
    var status: String?
    var busy = false
    private var window: NSWindow?

    nonisolated static let api = URL(string: "https://api.github.com/repos/nicholaslegit-sys/deadfall/releases/latest")!
    nonisolated static let downloads = Diagnostics.home.appending(path: "releases/download")

    /// At launch, before any window: what's new since the version last opened (not on a first run, which has the welcome
    /// window), or the question if it's unanswered; then a look once a day while you've said yes.
    func start() {
        let defaults = UserDefaults.standard, now = Telemetry.version
        let seen = defaults.string(forKey: "updates.seen"), returning = defaults.bool(forKey: "welcomed")
        defaults.set(now, forKey: "updates.seen")
        let news = Self.whatsNew(seen: seen, now: now, in: Changelog.bundled)
        Task {
            try? await Task.sleep(for: .seconds(2))         // after the main window, not under it
            if returning && !news.isEmpty { show(.whatsNew(news)) } else if returning && daily == nil { show(.ask) }
            while !Task.isCancelled {
                let last = defaults.object(forKey: "updates.checked") as? Date ?? .distantPast
                if daily == true && last.timeIntervalSinceNow < -86_400 { await check(quietly: true) }
                try? await Task.sleep(for: .seconds(3600))
            }
        }
    }

    /// The releases after `seen` up to this one. A Mac that never recorded one hears about this version only.
    nonisolated static func whatsNew(seen: String?, now: String, in releases: [Changelog.Release]) -> [Changelog.Release] {
        guard seen != now else { return [] }
        return releases.filter { r in !Changelog.newer(r.version, than: now) && (seen.map { Changelog.newer(r.version, than: $0) } ?? (r.version == now)) }
    }

    /// Quietly, once a day: shows a new version unless you said Later to it, and notifies you. Asked for: says what it found.
    func check(quietly: Bool) async {
        busy = true
        defer { busy = false }
        do {
            let latest = try await Self.latest()
            UserDefaults.standard.set(Date(), forKey: "updates.checked")
            guard Changelog.newer(latest.version, than: Telemetry.version) else { status = "Deadfall \(Telemetry.version) is the newest."; return }
            status = "Deadfall \(latest.version) is out."
            if quietly && UserDefaults.standard.string(forKey: "updates.later") == latest.version { return }
            show(.available(latest))
            if quietly { notify("Deadfall \(latest.version) is out", "See what changed, and update when you're ready.") }
        } catch {
            // No answer, or GitHub limiting requests, isn't the day's check: the next hourly look tries again.
            if (error as? Problem)?.later != true { UserDefaults.standard.set(Date(), forKey: "updates.checked") }
            if !quietly { status = error.localizedDescription }
        }
    }

    /// What an answer from GitHub other than 200 means: `missing` for 404, otherwise come back later (403 and 429 are its
    /// rate limit). nil for 200, or for a file, as the self-test reads.
    nonisolated static func problem(_ response: URLResponse, missing: String) -> Problem? {
        guard let code = (response as? HTTPURLResponse)?.statusCode, code != 200 else { return nil }
        return code == 404 ? Problem(errorDescription: missing)
            : Problem(errorDescription: "Couldn't check GitHub right now (it answered \(code)). Try again later.", later: true)
    }

    nonisolated static func latest(from url: URL = api) async throws -> Latest {
        var request = Telemetry.request(url)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        guard let (data, response) = try? await Telemetry.session.data(for: request) else { throw Problem(errorDescription: "Couldn't reach GitHub.", later: true) }
        if let p = problem(response, missing: "GitHub has no release to offer yet.") { throw p }
        struct Release: Decodable { let tag_name: String, body: String? }
        guard let r = try? JSONDecoder().decode(Release.self, from: data) else { throw Problem(errorDescription: "GitHub's answer didn't make sense.") }
        let version = r.tag_name.hasPrefix("v") ? String(r.tag_name.dropFirst()) : r.tag_name
        guard version.range(of: #"^\d+\.\d+\.\d+$"#, options: .regularExpression) != nil else { throw Problem(errorDescription: "GitHub's newest release isn't named like a version.") }
        return Latest(version: version, changes: Changelog.parse(r.body ?? "").first?.changes ?? [])
    }

    /// A file from a version's release, refused unless it matches the release's SHA256SUMS.txt. Returns it and its hash.
    nonisolated static func download(_ name: String, version: String, from base: URL = downloads) async throws -> (Data, String) {
        let sums = try await fetch("SHA256SUMS.txt", version: version, from: base), file = try await fetch(name, version: version, from: base)
        let want = String(decoding: sums, as: UTF8.self).split(separator: "\n").first { $0.hasSuffix("  " + name) }.map { String($0.prefix(64)) }
        let got = SHA256.hash(data: file).map { String(format: "%02x", $0) }.joined()
        guard want == got else { throw Problem(errorDescription: "The download didn't match the release's checksum, so nothing was installed.") }
        return (file, got)
    }

    /// One file of a release, unchecked: the caller checks it.
    nonisolated static func fetch(_ file: String, version: String, from base: URL = downloads) async throws -> Data {
        guard let (data, r) = try? await Telemetry.session.data(for: Telemetry.request(base.appending(path: "v\(version)").appending(path: file))) else {
            throw Problem(errorDescription: "Couldn't download it from GitHub.")
        }
        // A missing file is GitHub's "Not Found" page, which would otherwise read as a checksum mismatch.
        if let p = problem(r, missing: "The \(version) release on GitHub has no \(file), so nothing was installed.") { throw p }
        return data
    }

    /// Root copies the package somewhere only root can change, checks that copy against the hash Deadfall checked, and
    /// installs it, so nothing running as you can swap it between the check and the install.
    nonisolated static func installLines(pkg: String, sha256: String, team: String? = nil) -> [String] {
        var lines = ["D=$(/usr/bin/mktemp -d /private/tmp/deadfall-update.XXXXXX) || exit 1",
         "/bin/cp \(shellQuote(pkg)) \"$D/u.pkg\"",
         "if [ \"$(/usr/bin/shasum -a 256 \"$D/u.pkg\" | /usr/bin/awk '{print $1}')\" != \(shellQuote(sha256)) ]; then /bin/rm -rf \"$D\"; echo 'The download changed after it was checked, so nothing was installed.' >&2; exit 1; fi",
        ]
        if let team {
            // Authenticate the root-owned copy, after the digest check. Only the leaf certificate counts.
            guard team.utf8.count == 10, team.range(of: #"^[A-Z0-9]{10}$"#, options: .regularExpression) != nil else { return ["exit 1"] }
            lines += [
                "SIGNATURE=$(LC_ALL=C /usr/sbin/pkgutil --check-signature \"$D/u.pkg\") || { /bin/rm -rf \"$D\"; exit 1; }",
                "printf '%s\\n' \"$SIGNATURE\" | /usr/bin/grep -Eq '^[[:space:]]*1\\. Developer ID Installer: .+ \\(\(team)\\)$' || { /bin/rm -rf \"$D\"; echo 'Unexpected installer publisher.' >&2; exit 1; }",
                "/usr/sbin/spctl --assess --type install \"$D/u.pkg\" || { /bin/rm -rf \"$D\"; echo 'Gatekeeper rejected this update.' >&2; exit 1; }"
            ]
        }
        return lines + ["/usr/sbin/installer -pkg \"$D/u.pkg\" -target /; R=$?",
                        "/bin/rm -rf \"$D\"", "exit $R"]
    }

    func install(_ l: Latest) async {
        busy = true
        defer { busy = false }
        do {
            status = "Downloading Deadfall \(l.version)…"
            let (pkg, sha) = try await Self.download("Deadfall-\(l.version).pkg", version: l.version)
            let file = FileManager.default.temporaryDirectory.appending(path: "Deadfall-\(l.version)-\(UUID().uuidString).pkg")
            try pkg.write(to: file)
            defer { try? FileManager.default.removeItem(at: file) }
            let team: String?
            switch signature(of: Bundle.main.bundleURL) {
            case .developer(let id): team = id
            case .adhoc:
                team = nil
                status = "Verifying GitHub build provenance…"
                let gh = "/opt/homebrew/bin/gh"
                guard FileManager.default.isExecutableFile(atPath: gh) else {
                    throw Problem(errorDescription: "Updating this build checks who built it with the GitHub CLI: install it with Homebrew (brew install gh), or update with the one-line installer in the install guide. Nothing was installed.")
                }
                var env: [String] = [], args = ["attestation", "verify", file.path, "--format", "json", "--repo", "nicholaslegit-sys/deadfall",
                            "--signer-workflow", "nicholaslegit-sys/deadfall/.github/workflows/release.yml", "--source-ref", "refs/heads/main"]
                // The release's own attestation: gh checks its signature and who made it offline, with no GitHub login. A
                // release without one is looked up on GitHub instead, which needs gh logged in.
                let bundle = FileManager.default.temporaryDirectory.appending(path: "Deadfall-\(l.version)-\(UUID().uuidString).sigstore.json")
                defer { try? FileManager.default.removeItem(at: bundle) }
                if let b = try? await Self.fetch("Deadfall-\(l.version).sigstore.json", version: l.version), (try? b.write(to: bundle)) != nil {
                    args += ["--bundle", bundle.path]
                    // No login needed, so gh looks for its settings in a folder that isn't there. Its usual one holds
                    // Deadfall's GitHub CLI decoy if you had no gh when protection was turned on, and opening that freezes gh.
                    env = ["GH_CONFIG_DIR=\(bundle.path).gh"]
                }
                let provenance = await shAsync("/usr/bin/env", env + [gh] + args)
                guard provenance.ok,
                      ReleasePolicy.matches(provenance.out, name: "Deadfall-\(l.version).pkg", sha256: sha),
                      sha256(of: file) == sha else {
                    throw Problem(errorDescription: "GitHub build provenance could not be verified, so nothing was installed. Check your connection, or update with the one-line installer in the install guide.")
                }
            default: throw Problem(errorDescription: "Deadfall's signature could not be verified. Nothing was installed.")
            }
            status = "macOS asks for your password to install it."
            let r = await runAsAdmin(Self.installLines(pkg: file.path, sha256: sha, team: team))
            guard r.ok else { status = r.err.contains("-128") ? nil : "It didn't install: \(r.err.trimmingCharacters(in: .whitespacesAndNewlines))"; return }
            status = "Installed. Deadfall reopens as \(l.version)."
            relaunch()
        } catch {
            status = error.localizedDescription
        }
    }

    /// Quits, and once it's gone opens the new copy, where the package put it: this copy may have run from somewhere else.
    /// Asking ps, not signalling: Deadfall's helper watches signals to it.
    private func relaunch() {
        close()
        Self.reopen("/Applications/Deadfall.app")
    }

    /// Set by reopen: the quit it asks for was already approved (Touch ID, then the admin password).
    static private(set) var relaunching = false

    /// Quits, then opens `app` once this process is gone. A welcome checklist open now opens again.
    static func reopen(_ app: String) {
        if WelcomeView.showing { UserDefaults.standard.set(false, forKey: "welcomed") }
        relaunching = true
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "for i in $(seq 120); do /bin/ps -p \"$0\" >/dev/null || break; sleep 0.5; done; /usr/bin/open -a \"$1\"",
                       String(getpid()), app]
        try? p.run()
        NSApp.terminate(nil)
        relaunching = false         // only reached if macOS refused to quit: the next Quit asks for Touch ID again
    }

    func later(_ l: Latest) {
        UserDefaults.standard.set(l.version, forKey: "updates.later")
        close()
    }

    func show(_ s: Shown) {
        close()
        let host = NSHostingController(rootView: UpdateView(shown: s))
        host.sizingOptions = .preferredContentSize
        let w = NSWindow(contentViewController: host)
        w.styleMask = [.titled, .closable, .fullSizeContentView]
        w.titlebarAppearsTransparent = true
        w.titleVisibility = .hidden
        w.title = "Deadfall updates"
        w.isMovableByWindowBackground = true
        w.isReleasedWhenClosed = false
        w.center()
        w.makeKeyAndOrderFront(nil)
        NSApp.activate()
        window = w
    }

    func close() {
        window?.close()
        window = nil
    }
}

/// One change: its kind as a small block of ink with its symbol, then what changed.
struct ChangeRow: View {
    let change: Changelog.Change
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Label(change.kind.rawValue.uppercased(), systemImage: change.kind.symbol)
                .font(.caption2.weight(.heavy)).tracking(0.4)
                .foregroundStyle(.white)
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(change.kind.color, in: RoundedRectangle(cornerRadius: 3))
                .fixedSize()
                .frame(width: 104, alignment: .leading)
            Text(Updates.inline(change.text)).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

extension Updates {
    /// Release notes come from the release, not from the app: bold and code show, but no link in them can be clicked.
    nonisolated static func inline(_ s: String) -> AttributedString {
        var a = (try? AttributedString(markdown: s, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace))) ?? AttributedString(s)
        for run in a.runs where run.link != nil { a[run.range].link = nil }
        return a
    }
}

struct UpdateView: View {
    let shown: Updates.Shown
    private var updates: Updates { Updates.shared }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(title).font(.display(26)).tracking(-0.4).offRegister(1.5).accessibilityAddTraits(.isHeader)
            switch shown {
            case .whatsNew(let releases): changes(releases)
            case .available(let l):
                Text("You have \(Telemetry.version). Updating asks for your password, installs it, and reopens Deadfall.").foregroundStyle(.secondary)
                changes([Changelog.Release(version: l.version, changes: l.changes)])
            case .ask: EmptyView()
            }
            if asking {
                Text("Check for a new version once a day? Deadfall asks GitHub for its newest release. GitHub sees your Mac's internet address, as any website would; nothing else is sent, and nothing installs until you say so.")
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 10) {
                if updates.busy { ProgressView().controlSize(.small) }
                if let s = updates.status, case .available = shown { Text(s).font(.callout).foregroundStyle(.secondary) }
                Spacer()
                buttons
            }
        }
        .padding(28)
        .frame(width: 620)
        .printed()
    }

    private var title: String {
        switch shown {
        case .whatsNew(let r): r.count == 1 ? "What's new in \(r[0].version)" : "What's new"
        case .ask: "Keep Deadfall up to date?"
        case .available(let l): "Deadfall \(l.version) is out"
        }
    }
    private var asking: Bool {
        switch shown { case .available: false; default: updates.daily == nil }
    }

    @ViewBuilder private var buttons: some View {
        if asking {
            Button("Not now") { updates.daily = false; updates.close() }.buttonStyle(.outlined).keyboardShortcut(.cancelAction)
            Button("Check daily") { updates.daily = true; updates.close() }.buttonStyle(.inked).keyboardShortcut(.defaultAction)
        } else if case .available(let l) = shown {
            Button("Later") { updates.later(l) }.buttonStyle(.outlined).keyboardShortcut(.cancelAction).disabled(updates.busy)
            Button("Update") { Task { await updates.install(l) } }.buttonStyle(.inked).keyboardShortcut(.defaultAction).disabled(updates.busy)
        } else {
            Button("Done") { updates.close() }.buttonStyle(.inked).keyboardShortcut(.defaultAction)
        }
    }

    private func changes(_ releases: [Changelog.Release]) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(releases) { r in
                    if releases.count > 1 { Text(r.version).font(.headline).padding(.top, 4) }
                    ForEach(r.changes, id: \.self) { ChangeRow(change: $0) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxHeight: 420)
        .fixedSize(horizontal: false, vertical: true)
    }
}
