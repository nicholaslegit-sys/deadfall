import AppKit
import Foundation

/// Other apps Deadfall tells when it catches something. Each is off until you set it up in Settings › Apps.
/// - Shortcuts: a shortcut of yours runs for every catch, with what was caught as its input.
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
        /// The programs that led to it, one per line; empty when the helper didn't record them.
        var story = ""
    }

    private let defaults = UserDefaults.standard

    /// Called for every catch. Never throws or blocks: a broken integration must not get in the way of protection.
    func report(_ c: Catch) {
        if let name = shortcutName { Self.runShortcut(name, with: c) }
        if telegramReady { Task { _ = await sendTelegram(Self.message(c)) } }
        if let folder = obsidianFolder { _ = try? Self.writeNote(c, in: URL(filePath: folder)) }
    }

    // MARK: Shortcuts

    static let shortcutsID = "com.apple.shortcuts"
    var shortcutName = UserDefaults.standard.string(forKey: "shortcutName") {
        didSet { defaults.set(shortcutName, forKey: "shortcutName") }
    }

    /// Your shortcuts, by name, from macOS's own `shortcuts` tool.
    nonisolated static func shortcutNames() -> [String] {
        sh("/usr/bin/shortcuts", ["list"]).out.split(separator: "\n").map(String.init).filter { !$0.isEmpty }
    }

    /// What a shortcut gets as input: a JSON file a shortcut can read with "Get Dictionary from Input".
    nonisolated static func shortcutInput(_ c: Catch) -> Data {
        let fields = ["title": c.title, "detail": c.detail, "program": c.program, "rule": c.rule,
                      "severity": c.severity, "action": c.action, "date": c.date.formatted(.iso8601)]
        return (try? JSONSerialization.data(withJSONObject: fields, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])) ?? Data()
    }

    /// Runs the shortcut in the background; the name goes to `shortcuts` as one argument, never through a shell.
    @discardableResult
    nonisolated static func runShortcut(_ name: String, with c: Catch) -> Task<Bool, Never> {
        Task.detached {
            let input = FileManager.default.temporaryDirectory.appending(path: "deadfall-catch-\(UUID().uuidString).json")
            defer { try? FileManager.default.removeItem(at: input) }
            guard (try? shortcutInput(c).write(to: input)) != nil else { return false }
            return sh("/usr/bin/shortcuts", ["run", name, "--input-path", input.path]) { p in
                // A shortcut that waits on you or hangs is ended after 30 seconds, so a burst of catches can't pile them up.
                DispatchQueue.global().asyncAfter(deadline: .now() + 30) { if p.isRunning { p.terminate() } }
            }.ok
        }
    }

    // MARK: Telegram

    var telegramChat = UserDefaults.standard.string(forKey: "telegramChat") ?? "" {
        didSet { defaults.set(telegramChat, forKey: "telegramChat") }
    }
    var telegramBot = UserDefaults.standard.string(forKey: "telegramBot") ?? "" {   // the bot's @name, not its token
        didSet { defaults.set(telegramBot, forKey: "telegramBot") }
    }
    /// What you send the bot to connect: anyone can message a bot, so the chat that sends this, shown only here, is yours.
    private(set) var telegramCode = Integrations.newCode()
    nonisolated static func newCode() -> String { String((0..<12).map { _ in "abcdefghjkmnpqrstuvwxyz23456789".randomElement()! }) }
    /// Opens the bot in Telegram with a Start button that sends the code.
    var telegramLink: URL? { URL(string: "tg://resolve?domain=\(telegramBot)&start=\(telegramCode)") }
    var telegramReady: Bool { !telegramChat.isEmpty && Secrets.get("telegram") != nil }

    /// Objective-See's DoNotDisturb idea: the screen waking while the Mac is locked means someone may be at it.
    /// Telegram only, since whoever is at the Mac would see a notification. Owners get one too each time they wake it.
    var wakeAlerts = UserDefaults.standard.bool(forKey: "wakeAlerts") {
        didSet { defaults.set(wakeAlerts, forKey: "wakeAlerts"); watchWakes() }
    }
    @ObservationIgnored private var wakeWatch: NSObjectProtocol?
    @ObservationIgnored private var lastWake = Date.distantPast

    func watchWakes() {
        if let w = wakeWatch { NSWorkspace.shared.notificationCenter.removeObserver(w); wakeWatch = nil }
        guard wakeAlerts else { return }
        wakeWatch = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.screenWoke() }
        }
    }

    private func screenWoke() {
        let locked = (CGSessionCopyCurrentDictionary() as? [String: Any])?["CGSSessionScreenIsLocked"] as? Bool == true
        guard locked, telegramReady, Date().timeIntervalSince(lastWake) > 300 else { return }
        lastWake = Date()
        let text = "Your Mac's screen woke at \(Date().formatted(date: .omitted, time: .shortened)) while it was locked. If that wasn't you, someone may be at it."
        // Right after a wake the network may not be back yet.
        Task { for _ in 0..<3 { if await sendTelegram(text) { return }; try? await Task.sleep(for: .seconds(10)) } }
    }

    /// A catch as a Telegram message, which holds 4,096 characters at most, counted in UTF-16 units: one letter with
    /// many accents is one Character but thousands of those, and a message over the limit isn't sent at all.
    nonisolated static func message(_ c: Catch) -> String {
        let m = "🪤 \(c.title)\n\(c.detail)" + (c.program.isEmpty ? "" : "\n\(c.program)") + (c.story.isEmpty ? "" : "\n\nHow it started:\n" + c.story)
        return m.utf16.count <= 4096 ? m : String(decoding: Array(m.utf16.prefix(4095)), as: UTF16.self) + "…"
    }

    nonisolated static func validToken(_ t: String) -> Bool { t.range(of: #"^\d{5,}:[A-Za-z0-9_-]{30,}$"#, options: .regularExpression) != nil }

    /// Saves the token, learns the bot's name, then looks for the chat you messaged it from.
    func connectTelegram(token: String?) async -> String? {
        if let token {
            let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
            guard Self.validToken(t) else { return "That doesn't look like a bot token. BotFather gives one like 123456789:AA…" }
            Secrets.set("telegram", t)
            telegramChat = ""
            telegramCode = Self.newCode()
        }
        guard let me = await telegram("getMe") else { return "Telegram didn't accept the token. Check it in BotFather." }
        telegramBot = (me["result"] as? [String: Any])?["username"] as? String ?? ""
        guard let updates = await telegram("getUpdates")?["result"] as? [[String: Any]], let chat = Self.chat(in: updates, code: telegramCode)
        else { return "Now open @\(telegramBot) with the button here and press Start (or send it /start \(telegramCode)), then press Connect again." }
        telegramChat = chat
        return await sendTelegram("Deadfall is connected. You'll hear here when it catches something.") ? nil : "Connected, but the first message didn't go through."
    }

    /// The chat that sent the code. Only that one: whoever messaged the bot last could be anybody who found its name.
    nonisolated static func chat(in updates: [[String: Any]], code: String) -> String? {
        updates.compactMap { u -> String? in
            guard let m = u["message"] as? [String: Any], (m["text"] as? String)?.trimmingCharacters(in: .whitespaces) == "/start \(code)",
                  let id = (m["chat"] as? [String: Any])?["id"] else { return nil }
            return "\(id)"
        }.last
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
        let safe = c.title.components(separatedBy: CharacterSet(charactersIn: "/\\:*?\"<>|#^[]").union(.controlCharacters)).joined(separator: " ")
        var url = folder.appending(path: "\(stamp.replacingOccurrences(of: ":", with: "")) \(safe.prefix(80)).md")
        var n = 2
        while FileManager.default.fileExists(atPath: url.path) {
            url = folder.appending(path: "\(stamp.replacingOccurrences(of: ":", with: "")) \(safe.prefix(80)) \(n).md"); n += 1
        }
        func yaml(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\n", with: "\\n").replacingOccurrences(of: "\r", with: "\\r")
                .unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.map(String.init).joined() + "\""
        }
        var props = ["date: \(c.date.formatted(.iso8601))"]
        for (k, v) in [("program", c.program), ("rule", c.rule), ("severity", c.severity), ("action", c.action)] where !v.isEmpty {
            props.append("\(k): \(yaml(v))")
        }
        props.append("tags: [deadfall]")
        // A caught program names itself and its files: written so Obsidian shows it and runs, links or loads nothing in it.
        let title = plain(c.title.components(separatedBy: .newlines).joined(separator: " "))
        let body = "---\n" + props.joined(separator: "\n") + "\n---\n\n# \(title)\n\n\(plain(c.detail))\n"
            + (c.program.isEmpty ? "" : "\nProgram: \(plain(c.program))\n")
            + (c.story.isEmpty ? "" : "\n## How it started\n\n\(fenced(c.story))\n")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try body.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    /// Markdown that reads as written: every sign that could make a link, an embed, code or a Dataview query is escaped.
    nonisolated static func plain(_ s: String) -> String {
        var out = ""
        for ch in s {
            if "\\`*_[]()!<>#|~=$%{}^&".contains(ch) { out.append("\\") }
            out.append(ch)
        }
        return out
    }

    /// A code block no line in it can end, and that no plugin claims.
    nonisolated static func fenced(_ s: String) -> String {
        let fence = String(repeating: "`", count: max(3, (s.split { $0 != "`" }.map(\.count).max() ?? 0) + 1))
        return fence + "text\n" + s + "\n" + fence
    }

    func openObsidianFolder() {
        guard let f = obsidianFolder, var c = URLComponents(string: "obsidian://open") else { return }
        c.queryItems = [URLQueryItem(name: "path", value: f)]
        if let url = c.url { NSWorkspace.shared.open(url) }
    }
}
