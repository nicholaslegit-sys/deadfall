import SwiftUI
import AppKit

/// A program allowed to read decoys or guarded files: an app bundle or one executable, pinned to who signed it.
struct TrustedApp: Codable, Hashable, Identifiable {
    let path: String
    let team: String            // developer team; "" when unsigned or ad-hoc
    /// With no developer, the code hashes of its programs when it was trusted: anything else put at its path isn't trusted.
    /// nil in settings from before these were kept, which trust the path alone.
    var code: [String]? = nil
    var id: String { path }
    var name: String { ((path as NSString).lastPathComponent as NSString).deletingPathExtension }
    var pinned: Bool { !team.isEmpty }
    var hashed: Bool { !(code ?? []).isEmpty }

    /// Reads the signature now, so trust can't be inherited by different code placed at the same path later.
    static func from(_ path: String) -> TrustedApp? {
        switch signature(of: URL(fileURLWithPath: path)) {
        case .developer(let team): TrustedApp(path: path, team: team)
        // Apple's own on the sealed system can't change; anywhere else, an Apple app is a folder of files you can edit.
        case .apple: sealed(path) ? TrustedApp(path: path, team: "") : TrustedApp(path: path, team: "", code: codeHashes(path))
        case .adhoc, .unsigned, .selfSigned: TrustedApp(path: path, team: "", code: codeHashes(path))
        case .broken: nil
        }
    }

    /// What to trust from a catch, given what's on disk now: nil when it can't be tied to what was caught. Never by place
    /// alone: a broken signature, another developer, or code without the caught build in it is refused.
    static func trusting(_ now: TrustedApp?, caught i: Incident) -> TrustedApp? {
        guard let now, now.team == i.team else { return nil }
        if now.pinned || (now.code == nil && sealed(now.path)) { return now }
        guard let h = i.cdhash, h.count == 40, h.contains(where: { $0 != "0" }), now.code?.contains(h) == true else { return nil }
        return now
    }

    static func sealed(_ path: String) -> Bool { ["/System/", "/usr/", "/bin/", "/sbin/"].contains(where: path.hasPrefix) }

    /// The code hash of every program in an app, or of the one program: what the helper sees run.
    static func codeHashes(_ path: String) -> [String] {
        let fm = FileManager.default
        let files = path.hasSuffix(".app") ? (fm.enumerator(atPath: path)?.compactMap { $0 as? String }.map { path + "/" + $0 } ?? []) : [path]
        var out: Set<String> = []
        for f in files.prefix(20_000) where fm.isExecutableFile(atPath: f) {
            guard let head = Analysis.plainBytes(f, max: 4, follow: false), head.count == 4,
                  [[0xCF, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE], [0xCE, 0xFA, 0xED, 0xFE]].contains(Array(head)) else { continue }
            var code: SecStaticCode?, info: CFDictionary?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: f) as CFURL, [], &code) == errSecSuccess, let code,
                  SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
                  let unique = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { continue }
            out.insert(unique.map { String(format: "%02x", $0) }.joined())
        }
        return out.sorted()
    }

    /// An Electron app that lets any script run as it: its developer left RunAsNode, NODE_OPTIONS or --inspect on (fuses 0,
    /// 2, 3 after Electron's fuse sentinel). Trusting it would trust every script started through it.
    static func runsScripts(_ app: String) -> Bool {
        let framework = app + "/Contents/Frameworks/Electron Framework.framework/Electron Framework"
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: framework), options: .alwaysMapped) else { return false }
        let sentinel = Data("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX".utf8)
        var from = data.startIndex
        while let r = data.range(of: sentinel, in: from..<data.endIndex) {     // one wire per architecture
            let wire = r.upperBound + 2                                         // a version byte, then the count
            guard wire <= data.endIndex else { break }
            let fuses = data[wire..<min(wire + Int(data[r.upperBound + 1]), data.endIndex)]
            if [0, 2, 3].contains(where: { fuses.count > $0 && fuses[fuses.startIndex + $0] == UInt8(ascii: "1") }) { return true }
            from = r.upperBound
        }
        return false
    }

    /// The app bundle a process belongs to, or the executable itself.
    static func owner(of exe: String) -> String {
        guard let r = exe.range(of: ".app/") else { return exe }
        return String(exe[..<r.lowerBound]) + ".app"
    }

    var arg: [String: Any] { hashed ? ["path": path, "team": team, "code": code ?? []] : ["path": path, "team": team] }
}

/// Real secrets only their own app, and Apple's services, may read.
struct GuardedFile: Codable, Hashable, Identifiable {
    let id: String
    let label: String
    var symbol = "lock.doc.fill"
    let root: String                // from home unless absolute; a folder ends in "/"
    var apps: [String] = []         // the apps that own it
    var anySigned = false           // any app with a developer signature may read it too
    var custom = false

    var path: String { root.hasPrefix("/") ? root : Paths.home.path + "/" + root }
    var shown: String { root.hasPrefix("/") ? (root as NSString).abbreviatingWithTildeInPath : "~/" + root }
    /// Built-in guards apply only where the app and its data are actually on this Mac.
    var present: Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: path) && (custom || apps.isEmpty || apps.contains { fm.fileExists(atPath: $0) })
    }
    var allowed: String {
        let names = Array(Set(apps.map { (($0 as NSString).lastPathComponent as NSString).deletingPathExtension })).sorted()
        let who = names.isEmpty ? [] : [names.joined(separator: " or ")]
        return Self.list(who + (anySigned ? ["apps with a developer signature"] : []) + ["Apple's own services"])
    }
    static func list(_ items: [String]) -> String { ListFormatter.localizedString(byJoining: items) }

    static let builtIn: [GuardedFile] = {
        let support = "Library/Application Support/"
        return [
            .init(id: "keychain", label: "login keychain", symbol: "key.horizontal.fill", root: "Library/Keychains/", anySigned: true),
            .init(id: "notes", label: "Apple Notes", symbol: "note.text", root: "Library/Group Containers/group.com.apple.notes/"),
            .init(id: "telegram", label: "Telegram session", symbol: "paperplane.fill", root: support + "Telegram Desktop/",
                  apps: ["/Applications/Telegram.app", "/Applications/Telegram Desktop.app"]),
            .init(id: "telegram-mac", label: "Telegram for Mac data", symbol: "paperplane.circle.fill",
                  root: "Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/", apps: ["/Applications/Telegram.app"]),
            .init(id: "exodus", label: "Exodus wallet", symbol: "bitcoinsign.circle.fill", root: support + "Exodus/", apps: ["/Applications/Exodus.app"]),
            .init(id: "electrum", label: "Electrum wallet", symbol: "bitcoinsign.circle", root: ".electrum/", apps: ["/Applications/Electrum.app"]),
            .init(id: "atomic", label: "Atomic Wallet", symbol: "atom", root: support + "atomic/", apps: ["/Applications/Atomic Wallet.app"]),
            .init(id: "ledger", label: "Ledger Live", symbol: "lock.rectangle.stack.fill", root: support + "Ledger Live/",
                  apps: ["/Applications/Ledger Live.app", "/Applications/Ledger Wallet.app"]),
            .init(id: "trezor", label: "Trezor Suite", symbol: "shield.lefthalf.filled", root: support + "@trezor/", apps: ["/Applications/Trezor Suite.app"]),
            .init(id: "bitcoin", label: "Bitcoin Core wallets", symbol: "bitcoinsign.square.fill", root: support + "Bitcoin/wallets/",
                  apps: ["/Applications/Bitcoin-Qt.app", "/Applications/Bitcoin Core.app"]),
            .init(id: "coinomi", label: "Coinomi wallet", symbol: "bitcoinsign.circle", root: support + "Coinomi/wallets/",
                  apps: ["/Applications/Coinomi.app", "/Applications/Coinomi Wallet.app"]),
            .init(id: "guarda", label: "Guarda wallet", symbol: "bitcoinsign.circle", root: support + "Guarda/", apps: ["/Applications/Guarda.app"]),
            .init(id: "wasabi", label: "Wasabi wallet", symbol: "bitcoinsign.circle", root: ".walletwasabi/client/Wallets/",
                  apps: ["/Applications/Wasabi Wallet.app"]),
            .init(id: "sparrow", label: "Sparrow wallet", symbol: "bitcoinsign.circle", root: ".sparrow/wallets/", apps: ["/Applications/Sparrow.app"]),
        ]
    }()

    /// What the helper gets, but for the apps: Tripwire.helperArgs adds them, pinned.
    var arg: [String: Any] { ["label": label, "root": path, "apps": [Any](), "anySigned": anySigned] }
}

/// Everything the Tripwire and Guarded files settings change. Saved as one value.
struct Tripwire: Codable, Equatable {
    enum Response: String, Codable, CaseIterable, Identifiable {
        case ask, askThenEnd, alert, end
        var id: String { rawValue }
        var title: String {
            switch self {
            case .ask: "Freeze it and ask me"
            case .askThenEnd: "Freeze it, end it if I don't answer"
            case .alert: "Only alert me"
            case .end: "End it right away"
            }
        }
    }

    var disabledDecoys: Set<String> = []
    var customDecoys: [Decoy] = []
    var disabledGuards: Set<String> = []
    var customGuards: [GuardedFile] = []
    var guardApps: [String: [TrustedApp]] = [:]     // apps added to a custom guard, pinned when added
    var trusted: [TrustedApp] = []
    var preventCustomReads: Bool?
    var response = Response.ask
    var endAfterMinutes = 10
    var learnUntil: Date?
    var canaries: [String: String] = [:]
    /// The alarm sound: nil for Deadfall's own, or the name of one of macOS's (Sosumi, Basso…). Optional so older settings still load.
    var sound: String?
    /// Ask for Touch ID before settings change. Optional so older settings still load.
    var lock: Bool?
    /// Code hashes of downloaded programs you let run past the first-run check. Optional so older settings still load.
    var approved: [String]?
    /// Each built-in guard's app, pinned to the developer that signed it when it was first applied. Root's copy keeps them,
    /// so an app swapped in later under the same name isn't trusted with what the real one keeps, and removing the app
    /// doesn't drop its guard. Optional so older settings still load.
    var pins: [String: String]?

    /// Root's pins, then for an app not pinned yet, the developer signing it now. Never an app with no developer: an
    /// unsigned or ad-hoc app at that path could be anybody's.
    func guardPins(root: [String: String]? = Tripwire.inForce?.pins) -> [String: String] {
        var p = root ?? [:]
        for g in GuardedFile.builtIn {
            for app in g.apps where p[app] == nil {
                if FileManager.default.fileExists(atPath: app), let t = TrustedApp.from(app), t.pinned { p[app] = t.team }
            }
        }
        return p
    }

    static var saved: Tripwire {
        UserDefaults.standard.data(forKey: "tripwire").flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) } ?? Tripwire()
    }
    func save() { UserDefaults.standard.set(try? JSONEncoder().encode(self), forKey: "tripwire") }

    /// What root's copy holds: all of it but the sound and the alarm style, which only change how a catch sounds
    /// and so don't need your password to change.
    var rooted: Tripwire { var t = self; t.sound = nil; t.pins = guardPins(); return t }

    /// What may go to root without you seeing it, as the installer package does on a first install: the baits you chose.
    /// Whatever trusts, approves or quiets comes only from you, in Deadfall.
    var baitOnly: Tripwire {
        var t = Tripwire()
        t.disabledDecoys = disabledDecoys; t.customDecoys = customDecoys; t.canaries = canaries; t.sound = sound
        return t
    }

    /// Before root has a copy, these settings come from a file any program running as you can write, so the password
    /// dialog says what they'd let through. nil when they let nothing through.
    var trustSummary: String? {
        var parts: [String] = []
        if !trusted.isEmpty { parts.append("trust " + GuardedFile.list(trusted.map(\.name)) + " with your decoys and guarded files") }
        let readers = Set(guardApps.values.flatMap { $0 }.map(\.name)).sorted()
        if !readers.isEmpty { parts.append("let " + GuardedFile.list(readers) + " read files you guarded") }
        if let n = approved?.count, n > 0 { parts.append("let \(n) paused download\(n == 1 ? "" : "s") run") }
        if response == .alert { parts.append("only alert, never freeze") }
        else if learning, let u = learnUntil { parts.append("only alert, never freeze, until " + u.formatted(date: .abbreviated, time: .omitted)) }
        if response == .end || response == .askThenEnd { parts.append("end caught programs" + (response == .end ? "" : " you don't answer for")) }
        let added = customGuards.filter { !disabledGuards.contains($0.id) }.map(\.label)
        if !added.isEmpty { parts.append("guard " + GuardedFile.list(added) + " from every app but Apple's") }
        if !disabledGuards.isEmpty { parts.append("leave \(disabledGuards.count) guarded place\(disabledGuards.count == 1 ? "" : "s") unwatched") }
        return parts.isEmpty ? nil : "Deadfall will " + GuardedFile.list(parts) + ". If you didn't choose that, cancel and check its Settings."
    }

    /// The settings the helper was installed with, from root's copy. nil while protection is off,
    /// so a copy left from before never outranks what you changed since.
    static var inForce: Tripwire? {
        guard FileManager.default.fileExists(atPath: Paths.daemonPlist) else { return nil }
        return (try? Data(contentsOf: Paths.rootSettings)).flatMap { try? JSONDecoder().decode(Tripwire.self, from: $0) }
    }

    /// The decoys and guarded places the helper watches, from the arguments root installed it with; a folder ends in "/".
    /// Not from your saved settings: anything running as you can write those, and would hide its files from a scan there.
    static func watched(_ args: [String]) -> [String] {
        zip(args, args.dropFirst()).compactMap { flag, value in
            switch flag {
            case "--decoy": value
            case "--guard": (try? JSONSerialization.jsonObject(with: Data(value.utf8)) as? [String: Any])?["root"] as? String
            default: nil
            }
        }
    }

    /// Whether the helper guards this path. As its inHome does, your home by another name counts as your home: on the data
    /// volume (a scan of the whole disk), a backup or a clone.
    static func covers(_ path: String, _ watched: [String], home: String = Paths.home.path + "/") -> Bool {
        guard !watched.isEmpty else { return false }
        let path = path.hasPrefix(home) ? path : path.range(of: home).map { String(path[$0.lowerBound...]) } ?? path
        return watched.contains { $0.hasSuffix("/") ? path.utf8.starts(with: $0.utf8) : path == $0 }
    }

    var guards: [GuardedFile] { GuardedFile.builtIn + customGuards }
    var learning: Bool { (learnUntil ?? .distantPast) > Date() }

    /// The helper's arguments for these settings, after the decoys that were placed.
    func helperArgs(decoys placed: [String]) -> [String] {
        func json(_ o: Any) -> String { String(decoding: (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data(), as: UTF8.self) }
        var a: [String] = []
        for p in placed { a += ["--decoy", p] }
        let pins = guardPins()
        let fm = FileManager.default
        for g in guards where !disabledGuards.contains(g.id)
            && (g.present || (!g.custom && fm.fileExists(atPath: g.path) && g.apps.contains { pins[$0] != nil })) {
            var arg = g.arg
            arg["apps"] = g.custom ? (guardApps[g.id] ?? []).map(\.arg)
                : g.apps.compactMap { app in pins[app].map { TrustedApp(path: app, team: $0).arg } }
            a += ["--guard", json(arg)]
            #if DEADFALL_ES
            if preventCustomReads == true, g.custom, let path = arg["root"] as? String, !path.hasSuffix("/") {
                a += ["--prevent", path]
            }
            #endif
        }
        for t in trusted { a += ["--trust", json(t.arg)] }
        for c in approved ?? [] { a += ["--approve", c] }
        switch response {
        case .ask: break
        case .askThenEnd: a += ["--end-after", String(min(max(1, endAfterMinutes), 240) * 60)]       // the Stepper's range: UserDefaults can hold anything
        case .alert: a += ["--response", "alert"]
        case .end: a += ["--response", "end"]
        }
        // Kept after it passes, so an expired learning period doesn't ask for another password.
        if let u = learnUntil, let s = Int(exactly: u.timeIntervalSince1970.rounded(.down)) { a += ["--alert-until", String(s)] }
        return a
    }

    /// Canary tokens are real credentials that phone home when used; check one at least looks like what it replaces.
    static func canaryProblem(_ text: String, for d: Decoy) -> String? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch d.content {
        case .aws:
            return t.range(of: #"aws_access_key_id\s*=\s*AKIA[0-9A-Z]{16}"#, options: .regularExpression) != nil
                && t.contains("aws_secret_access_key") ? nil : "Paste the whole AWS credentials file canarytokens.org gives you, from [default] down."
        case .kube:
            return t.contains("apiVersion") && t.contains("clusters:") && t.contains("users:") ? nil : "Paste the whole kubeconfig canarytokens.org gives you."
        default: return "This decoy doesn't take a canary key."
        }
    }
}

// MARK: - The alarm sound

@MainActor
enum Alarm {
    private static var playing: NSSound?

    /// macOS's own alert sounds, by name.
    nonisolated static var appleSounds: [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: "/System/Library/Sounds")) ?? [])
            .filter { $0.hasSuffix(".aiff") }.map { String($0.dropLast(5)) }.sorted()
    }

    /// nil is Deadfall's own sound, loaded by URL: NSSound(named:) never finds it, because name lookup skips .caf files.
    nonisolated static func sound(_ name: String?) -> NSSound? {
        guard let name else { return Bundle.main.url(forResource: "Tripped", withExtension: "caf").flatMap { NSSound(contentsOf: $0, byReference: true) } }
        return NSSound(named: name)
    }

    /// The sound's file name, as a notification asks for it.
    nonisolated static func soundFile(_ name: String?) -> String { name.map { "\($0).aiff" } ?? "Tripped.caf" }

    /// At most one alarm sound every `quiet` seconds, however many catches arrive together. Every sound Deadfall makes
    /// for a catch, its own or a notification's, asks here first, so a burst of catches can't turn into a burst of sound.
    static let quiet: TimeInterval = 10
    private static var lastChime = Date.distantPast
    static func mayChime(_ now: Date = Date()) -> Bool {
        guard now.timeIntervalSince(lastChime) >= quiet || now < lastChime else { return false }
        lastChime = now
        return true
    }

    /// Plays the sound chosen in Tripwire settings. Kept until it finishes, or it would stop as soon as it started.
    /// `force` is for you pressing Play in Settings; catches always go through `mayChime`.
    static func playSound(force: Bool = false) {
        guard force || mayChime() else { return }
        playing?.stop()
        playing = sound(Tripwire.saved.sound)
        playing?.play()
    }

    /// A made-up catch, for Preview the alert.
    static var sample: Incident {
        let exe = "/Users/you/Downloads/Installer.app/Contents/MacOS/Installer"
        return Incident(id: "preview", time: ISO8601DateFormatter().string(from: Date()), severity: "critical", rule: "decoy",
                        title: "Installer took the bait", detail: "It opened your AWS keys decoy, the way infostealers sweep for credentials. It's frozen.",
                        pid: 4242, pgid: 4242, scope: "group", exe: exe, team: "", platform: false, target: Paths.home.path + "/.aws/credentials", action: "frozen",
                        did: "opened a decoy that only something hunting for passwords would look for",
                        chain: [ChainNode(pid: 1, name: "launchd", exe: "/sbin/launchd", signer: "apple"),
                                ChainNode(pid: 4242, name: "Installer", exe: exe, signer: "adhoc", from: "https://downloads.example/Installer.dmg")])
    }
}
