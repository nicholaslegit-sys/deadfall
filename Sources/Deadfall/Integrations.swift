import AppKit
import Foundation

/// Other apps Deadfall tells when it catches something. Each is off until you set it up in Settings › Apps.
/// - Little Snitch: a rule group that denies caught programs any connection, opened in Little Snitch for you to approve.
/// - Telegram: a message from your own bot, so a catch reaches your phone. The bot token stays in the keychain.
/// - Obsidian: a note per catch in a folder of your vault, with properties you can query.
@Observable @MainActor
final class Integrations {
    static let shared = Integrations()

    struct Catch {
        var title: String
        var detail: String
        var program: String = ""
        var rule: String = ""
        var severity: String = ""
        var action: String = ""
        var date = Date()
        /// Programs a firewall may block: not Apple's own, which would break the Mac.
        var blockable = false
    }

    private let defaults = UserDefaults.standard

    /// Called for every catch. Never throws or blocks: a broken integration must not get in the way of protection.
    func report(_ c: Catch) {
        if snitchAuto, c.blockable, !c.program.isEmpty { block(c.program) }
        if telegramReady { Task { _ = await sendTelegram("🪤 \(c.title)\n\(c.detail)" + (c.program.isEmpty ? "" : "\n\(c.program)")) } }
        if let folder = obsidianFolder { try? Self.writeNote(c, in: URL(filePath: folder)) }
    }

    // MARK: Little Snitch

    static let snitchID = "at.obdev.littlesnitch"
    var snitchInstalled: Bool { NSWorkspace.shared.urlForApplication(withBundleIdentifier: Self.snitchID) != nil }
    var snitchBlocked: [String] = UserDefaults.standard.stringArray(forKey: "snitchBlocked") ?? [] {
        didSet { defaults.set(snitchBlocked, forKey: "snitchBlocked") }
    }
    var snitchAuto = UserDefaults.standard.bool(forKey: "snitchAuto") { didSet { defaults.set(snitchAuto, forKey: "snitchAuto") } }
    static let rulesFile = Paths.support.appending(path: "Deadfall blocks.lsrules")

    func block(_ program: String) { if !snitchBlocked.contains(program) { snitchBlocked.append(program) } }
    func unblock(_ program: String) { snitchBlocked.removeAll { $0 == program } }

    /// Little Snitch's rule group format: one deny rule per program, every connection, both ways.
    nonisolated static func lsrules(_ programs: [String]) -> Data {
        let rules: [[String: Any]] = programs.flatMap { p in ["outgoing", "incoming"].map { dir in
            ["action": "deny", "process": p, "remote": "any", "direction": dir,
             "notes": "Deadfall caught this program going for bait or a guarded file."] } }
        let group: [String: Any] = ["name": "Deadfall: caught programs",
                                    "description": "Programs Deadfall caught. They may not connect to anything.",
                                    "rules": rules]
        return (try? JSONSerialization.data(withJSONObject: group, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])) ?? Data()
    }

    /// Little Snitch opens the rule group and asks before adding it; nothing changes without your yes.
    func openInLittleSnitch() -> String? {
        guard let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: Self.snitchID) else { return "Little Snitch isn't installed." }
        do {
            try FileManager.default.createDirectory(at: Paths.support, withIntermediateDirectories: true)
            try Self.lsrules(snitchBlocked).write(to: Self.rulesFile, options: .atomic)
        } catch { return "Deadfall couldn't write the rules: \(error.localizedDescription)" }
        NSWorkspace.shared.open([Self.rulesFile], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
        return nil
    }

    // MARK: Telegram

    var telegramChat = UserDefaults.standard.string(forKey: "telegramChat") ?? "" {
        didSet { defaults.set(telegramChat, forKey: "telegramChat") }
    }
    var telegramBot = UserDefaults.standard.string(forKey: "telegramBot") ?? "" {   // the bot's @name, not its token
        didSet { defaults.set(telegramBot, forKey: "telegramBot") }
    }
    var telegramReady: Bool { !telegramChat.isEmpty && Secrets.get("telegram") != nil }

    nonisolated static func validToken(_ t: String) -> Bool { t.range(of: #"^\d{5,}:[A-Za-z0-9_-]{30,}$"#, options: .regularExpression) != nil }

    /// Saves the token, learns the bot's name, then looks for the chat you messaged it from.
    func connectTelegram(token: String?) async -> String? {
        if let token {
            let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
            guard Self.validToken(t) else { return "That doesn't look like a bot token. BotFather gives one like 123456789:AA…" }
            Secrets.set("telegram", t)
            telegramChat = ""
        }
        guard let me = await telegram("getMe") else { return "Telegram didn't accept the token. Check it in BotFather." }
        telegramBot = (me["result"] as? [String: Any])?["username"] as? String ?? ""
        guard let updates = await telegram("getUpdates")?["result"] as? [[String: Any]],
              let chat = updates.compactMap({ (($0["message"] as? [String: Any])?["chat"] as? [String: Any])?["id"] }).last
        else { return "Now send /start to @\(telegramBot) in Telegram, then press Connect again." }
        telegramChat = "\(chat)"
        return await sendTelegram("Deadfall is connected. You'll hear here when it catches something.") ? nil : "Connected, but the first message didn't go through."
    }

    func disconnectTelegram() { Secrets.set("telegram", ""); telegramChat = ""; telegramBot = "" }

    func sendTelegram(_ text: String) async -> Bool {
        await telegram("sendMessage", ["chat_id": telegramChat, "text": text])?["ok"] as? Bool == true
    }

    /// One Bot API call. The token goes in the URL path, as Telegram requires, and nowhere else.
    private func telegram(_ method: String, _ body: [String: Any] = [:]) async -> [String: Any]? {
        guard let token = Secrets.get("telegram"), let url = URL(string: "https://api.telegram.org/bot\(token)/\(method)") else { return nil }
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any], json["ok"] as? Bool == true else { return nil }
        return json
    }

    // MARK: Obsidian

    var obsidianFolder = UserDefaults.standard.string(forKey: "obsidianFolder") {
        didSet { defaults.set(obsidianFolder, forKey: "obsidianFolder") }
    }

    /// The vault a folder belongs to: the nearest folder above it with Obsidian's settings in it.
    nonisolated static func vault(of folder: URL) -> URL? {
        var dir = folder.standardizedFileURL
        while dir.path != "/" {
            if FileManager.default.fileExists(atPath: dir.appending(path: ".obsidian").path) { return dir }
            dir.deleteLastPathComponent()
        }
        return nil
    }

    /// A note with properties (date, program, rule, severity, action) that Obsidian's Bases and Dataview can query.
    @discardableResult
    nonisolated static func writeNote(_ c: Catch, in folder: URL) throws -> URL {
        let stamp = c.date.formatted(.iso8601.year().month().day().dateSeparator(.dash))
            + " " + c.date.formatted(.dateTime.hour(.twoDigits(amPM: .omitted)).minute(.twoDigits))
        let safe = c.title.components(separatedBy: CharacterSet(charactersIn: "/\\:*?\"<>|#^[]")).joined(separator: " ")
        var url = folder.appending(path: "\(stamp.replacingOccurrences(of: ":", with: "")) \(safe.prefix(80)).md")
        var n = 2
        while FileManager.default.fileExists(atPath: url.path) {
            url = folder.appending(path: "\(stamp.replacingOccurrences(of: ":", with: "")) \(safe.prefix(80)) \(n).md"); n += 1
        }
        func yaml(_ s: String) -> String { "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }
        var props = ["date: \(c.date.formatted(.iso8601))"]
        for (k, v) in [("program", c.program), ("rule", c.rule), ("severity", c.severity), ("action", c.action)] where !v.isEmpty {
            props.append("\(k): \(yaml(v))")
        }
        props.append("tags: [deadfall]")
        let body = "---\n" + props.joined(separator: "\n") + "\n---\n\n# \(c.title)\n\n\(c.detail)\n"
            + (c.program.isEmpty ? "" : "\nProgram: `\(c.program)`\n")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try body.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    func openObsidianFolder() {
        guard let f = obsidianFolder, var c = URLComponents(string: "obsidian://open") else { return }
        c.queryItems = [URLQueryItem(name: "path", value: f)]
        if let url = c.url { NSWorkspace.shared.open(url) }
    }
}
