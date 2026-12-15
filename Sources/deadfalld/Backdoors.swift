import Foundation

// MARK: - Settings that run programs, let someone in, or move your traffic
//
// Past the startup files: Git's settings and the AI tools' run programs every time you use them; login keys, sudo rules and
// password modules let someone in; the hosts file, proxies, DNS and trusted certificates decide where your traffic goes.
// Each file is read as the settings worth comparing, and only a setting that wasn't there before raises an alert.

/// What kind of place a watched setting lives in.
enum Spot: String { case git, ai, access, network }

/// One setting: as shown and compared, what it does, and how much it matters.
struct Setting: Equatable {
    let text: String
    let what: String
    let severity: Severity
}

func rank(_ s: Severity) -> Int { [.low: 0, .medium: 1, .high: 2, .critical: 3][s] ?? 0 }

let networkPrefs = "/Library/Preferences/SystemConfiguration/preferences.plist"
let adminTrust = "/Library/Security/Trust Settings/Admin.plist"

/// The AI tools' settings that list programs to start, from the home folder unless absolute.
let aiFiles = [".claude.json", ".claude/settings.json", "Library/Application Support/Claude/claude_desktop_config.json",
               ".cursor/mcp.json", ".cursor/hooks.json", "Library/Application Support/Code/User/mcp.json",
               "Library/Application Support/Code/User/settings.json", ".codeium/windsurf/mcp_config.json",
               ".gemini/settings.json", ".codex/config.toml",
               "/Library/Application Support/ClaudeCode/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-mcp.json"]

/// The files read for settings, for a home folder written with its trailing slash.
func spotFiles(home: String) -> [(path: String, spot: Spot)] {
    let git = [home + ".gitconfig", home + ".config/git/config", "/private/etc/gitconfig", "/opt/homebrew/etc/gitconfig", "/usr/local/etc/gitconfig",
               "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig", "/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig"]
    let access = [home + ".ssh/authorized_keys", home + ".ssh/authorized_keys2", "/private/var/root/.ssh/authorized_keys",
                  "/private/etc/ssh/sshd_config", "/private/etc/sudoers"]
    return git.map { ($0, .git) } + aiFiles.map { ($0.hasPrefix("/") ? $0 : home + $0, .ai) } + access.map { ($0, .access) }
        + ["/private/etc/hosts", networkPrefs, adminTrust].map { ($0, .network) }
}

/// Folders whose every file is read for settings. sudo skips names with a dot or ending in ~; nothing reads dot files.
let spotFolders: [(folder: String, spot: Spot)] = [("/private/etc/sudoers.d/", .access), ("/private/etc/pam.d/", .access), ("/private/etc/ssh/sshd_config.d/", .access)]

func spotFolderFile(_ path: String) -> Spot? {
    guard let f = spotFolders.first(where: { path.hasPrefix($0.folder) }) else { return nil }
    let name = path.dropFirst(f.folder.count)
    guard !name.isEmpty, !name.contains("/"), !name.hasPrefix("."), !name.hasSuffix("~"),
          !(f.folder.hasSuffix("sudoers.d/") && name.contains(".")) else { return nil }
    return f.spot
}

/// Every watched file that's there now, the folders' files included.
func spotPaths(home: String, includes: [String]) -> [(path: String, spot: Spot)] {
    let fm = FileManager.default
    let inFolders = spotFolders.flatMap { f in ((try? fm.contentsOfDirectory(atPath: f.folder)) ?? []).sorted().map { f.folder + $0 } }
        .compactMap { p in spotFolderFile(p).map { (p, $0) } }
    return (spotFiles(home: home) + includes.map { ($0, .git) }).filter { fm.fileExists(atPath: $0.path) } + inFolders
}

/// A file's settings, read as root but, outside the system's own list, only if you could read it yourself: a Git include
/// can point anywhere, and its lines end up on the Startup items page. nil: it isn't there, or is half-written and doesn't
/// parse, so what was last seen in it stands.
func settings(_ path: String, _ spot: Spot, home: String, uid: uid_t) -> [Setting]? {
    if path == networkPrefs { return (NSDictionary(contentsOfFile: path) as? [String: Any]).map(networkSettings) }
    if path == adminTrust { return (NSDictionary(contentsOfFile: path) as? [String: Any]).map(trustSettings) }
    let big = spot == .ai ? 4 << 20 : 256 << 10      // an AI tool's file is JSON, which can't be read in halves
    let system = !path.hasPrefix(home) && (spotFiles(home: home).contains { $0.path == path } || spotFolders.contains { path.hasPrefix($0.folder) })
    guard let text = readStartupFile(path, owner: system ? nil : uid, edge: big) else { return nil }
    let unread = text.contains(tooBig) ? [Setting(text: tooBig, what: "can't be checked: it's bigger than Deadfall reads", severity: .medium)] : []
    switch spot {
    case .git: return unread + gitSettings(gitConfig(text), home: home)
    case .ai: return unread.isEmpty ? (path.hasSuffix(".toml") ? tomlCommands(text, home: home) : jsonCommands(text, home: home)) : unread
    case .access:
        if path.hasSuffix("/authorized_keys") || path.hasSuffix("/authorized_keys2") { return unread + keySettings(text, root: !path.hasPrefix(home)) }
        if path.contains("/ssh/sshd_config") { return unread + sshdSettings(text) }
        if path.hasPrefix("/private/etc/pam.d/") { return unread + pamSettings(text) }
        return unread + sudoSettings(text)
    case .network: return unread + hostsSettings(text)
    }
}

// MARK: Judging a command or a folder

/// Where a program or folder lives, if that's odd: a folder any program writes to, a hidden folder deeper than your
/// home's own dot folders such as ~/.config, or your Library folder, where apps keep their files.
func oddPlace(_ path: String, home: String) -> String? {
    let p = path.hasPrefix("~/") ? home + path.dropFirst(2) : path.hasPrefix("$HOME/") ? home + path.dropFirst(6) : path
    guard p.hasPrefix("/") else { return nil }
    if ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/"].contains(where: p.hasPrefix) { return "is in a folder any program can write to" }
    let folders = p.hasPrefix(home) ? p.dropFirst(home.count).split(separator: "/").dropFirst() : p.split(separator: "/")[...]
    if folders.contains(where: { $0.hasPrefix(".") && $0 != "." && $0 != ".." }) { return "is in a hidden folder" }
    if p.hasPrefix(home + "Library/") { return "is in your Library folder, where apps keep their own files" }
    return nil
}

/// What's odd about a command: a risky line, or a program run from an odd place.
func oddCommand(_ command: String, home: String) -> String? {
    var c = command.trimmingCharacters(in: .whitespaces)
    if c.hasPrefix("!") { c.removeFirst() }
    if let why = riskyLines(c).first?.why { return why }
    let first: String
    if let q = c.first, q == "\"" || q == "'" { first = String(c.dropFirst().prefix { $0 != q }) }
    else { first = String(c.prefix { !$0.isWhitespace }) }
    return oddPlace(first, home: home).map { "runs a program that \($0)" }
}

// MARK: Git

/// A Git config file's settings, as (key, value): section and name in lower case, a subsection as written.
// Limit: one file; the files it includes are read as files of their own.
func gitConfig(_ text: String) -> [(key: String, value: String)] {
    var out: [(String, String)] = [], section = ""
    let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
    var i = 0
    while i < lines.count {
        var line = String(lines[i]); i += 1
        while line.hasSuffix("\\") && !line.hasSuffix("\\\\") && i < lines.count { line.removeLast(); line += lines[i]; i += 1 }
        var s = Substring(line).drop { $0 == " " || $0 == "\t" }
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { continue }
            let head = s[s.index(after: s.startIndex)..<close]
            if let q = head.firstIndex(of: "\"") {
                var sub = String(head[head.index(after: q)...])
                if sub.hasSuffix("\"") { sub.removeLast() }
                section = head[..<q].trimmingCharacters(in: .whitespaces).lowercased() + "." + sub.replacingOccurrences(of: "\\\"", with: "\"").replacingOccurrences(of: "\\\\", with: "\\")
            } else {
                section = head.trimmingCharacters(in: .whitespaces).lowercased()
            }
            s = s[s.index(after: close)...].drop { $0 == " " || $0 == "\t" }
        }
        if s.isEmpty || s.hasPrefix("#") || s.hasPrefix(";") || section.isEmpty { continue }
        let eq = s.firstIndex(of: "=")
        let name = (eq.map { s[..<$0] } ?? s).trimmingCharacters(in: .whitespaces).lowercased()
        guard !name.isEmpty, name.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" }) else { continue }
        out.append((section + "." + name, eq.map { gitValue(s[s.index(after: $0)...]) } ?? "true"))
    }
    return out
}

/// A value as Git reads it: quotes joined, escapes undone, a comment outside quotes dropped, outer spaces trimmed.
func gitValue(_ raw: Substring) -> String {
    var out = "", pending = "", quoted = false
    var it = raw.drop { $0 == " " || $0 == "\t" }.makeIterator()
    while let c = it.next() {
        if c == "\\" {
            guard let n = it.next() else { break }
            out += pending; pending = ""
            switch n { case "n": out += "\n"; case "t": out += "\t"; case "b": if !out.isEmpty { out.removeLast() }; default: out.append(n) }
        } else if c == "\"" {
            out += pending; pending = ""; quoted.toggle()
        } else if !quoted && (c == "#" || c == ";") {
            break
        } else if !quoted && (c == " " || c == "\t") {
            pending.append(c)
        } else {
            out += pending; pending = ""; out.append(c)
        }
    }
    return out
}

/// The Git settings that start a program, point Git at hooks, or send it through a proxy, judged.
func gitSettings(_ entries: [(key: String, value: String)], home: String) -> [Setting] {
    entries.compactMap { key, value in
        let parts = key.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        let section = String(parts.first!), name = String(parts.last!), sub = parts.count > 2
        let text = key + " = " + masked([value]).joined()
        enum Kind { case folder, sensitive, program, include, proxy }
        let kind: Kind, what: String
        switch (section, name) {
        case ("core", "hookspath"): (kind, what) = (.folder, "makes Git run the hooks in that folder, in every project")
        case ("init", "templatedir"): (kind, what) = (.folder, "copies that folder's hooks into every project you create or clone")
        case ("core", "fsmonitor"):
            guard !["true", "false", "yes", "no", "on", "off", "1", "0", ""].contains(value.lowercased()) else { return nil }
            (kind, what) = (.sensitive, "runs that program every time Git looks for changes")
        case ("core", "sshcommand"), ("core", "gitproxy"): (kind, what) = (.sensitive, "runs that program to reach your repositories")
        case ("core", "askpass"): (kind, what) = (.sensitive, "runs that program to ask for your Git passwords")
        case ("credential", "helper"): (kind, what) = (.sensitive, "hands your Git passwords and tokens to that program")
        case ("uploadpack", "packobjectshook"): (kind, what) = (.sensitive, "runs that program when someone fetches from you")
        case ("core", "pager"), ("pager", _): (kind, what) = (.program, "runs that program to show Git's output")
        case ("core", "editor"), ("sequence", "editor"): (kind, what) = (.program, "runs that program to edit messages")
        case ("diff", "external"), ("diff", "textconv"), ("diff", "command"), ("difftool", "cmd"), ("mergetool", "cmd"), ("merge", "driver"):
            (kind, what) = (.program, "runs that program to compare or merge files")
        case ("filter", "clean"), ("filter", "smudge"), ("filter", "process"): (kind, what) = (.program, "runs that program on files as they go in and out of projects")
        case ("gpg", "program"): (kind, what) = (.program, "runs that program to sign your commits")
        case ("alias", _) where value.hasPrefix("!"): (kind, what) = (.program, "makes a Git command run a shell command")
        case ("include", "path"), ("includeif", "path"): (kind, what) = (.include, "reads more Git settings from that file")
        case ("http", "proxy"): (kind, what) = (.proxy, "sends Git's traffic through that proxy")
        default: return nil
        }
        if section == "pager" && sub { return nil }
        switch kind {
        case .folder:
            let odd = oddPlace(value, home: home)
            return Setting(text: text, what: what + (odd.map { ", and the folder \($0)" } ?? ""), severity: odd == nil ? .medium : .high)
        case .sensitive, .program:
            if let odd = oddCommand(value, home: home) { return Setting(text: text, what: what + ", and it \(odd)", severity: .high) }
            let usual = ["", "osxkeychain", "store", "cache", "manager", "manager-core"].contains(value) || value.hasPrefix("cache ") || value.hasPrefix("store ")
                || ["gh auth git-credential", "glab auth git-credential", "git-credential-manager"].contains(where: value.contains)
            return Setting(text: text, what: what, severity: kind == .program || (section == "credential" && usual) ? .low : .medium)
        case .include: return Setting(text: text, what: what, severity: .low)
        case .proxy: return Setting(text: text, what: what, severity: .medium)
        }
    }
}

/// The files Git's settings include, and the hook folders they name: watched as well. One level of includes, at most 16
/// files and 8 folders.
func gitLinks(home: String, uid: uid_t) -> (includes: [String], hookDirs: [String]) {
    var includes: [String] = [], dirs: [String] = []
    func expand(_ v: String, from file: String) -> String {
        let p = v.hasPrefix("~/") ? home + v.dropFirst(2) : v.hasPrefix("/") ? v : ((file as NSString).deletingLastPathComponent + "/" + v)
        return (p as NSString).standardizingPath
    }
    func hooks(_ entries: [(key: String, value: String)], _ file: String) {
        for (k, v) in entries where !v.isEmpty && dirs.count < 8 {
            let dir = k == "core.hookspath" && (v.hasPrefix("/") || v.hasPrefix("~/")) ? expand(v, from: file)
                : k == "init.templatedir" ? expand(v, from: file) + "/hooks" : nil
            if let dir, !dirs.contains(dir) { dirs.append(dir) }
        }
    }
    for (file, _) in spotFiles(home: home).filter({ $0.spot == .git }) {
        guard let text = readStartupFile(file, owner: file.hasPrefix(home) ? uid : nil) else { continue }
        let entries = gitConfig(text)
        hooks(entries, file)
        for (k, v) in entries where (k == "include.path" || (k.hasPrefix("includeif.") && k.hasSuffix(".path"))) && !v.isEmpty && includes.count < 16 {
            let p = expand(v, from: file)
            var st = stat()
            guard !includes.contains(p), stat(p, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { continue }
            includes.append(p)
            if let t = readStartupFile(p, owner: uid) { hooks(gitConfig(t), p) }
        }
    }
    return (includes, dirs)
}

// MARK: AI tools

/// JSON with the comments and trailing commas VS Code's files allow taken out.
func plainJSON(_ s: String) -> String {
    var out = "", inString = false, escaped = false
    var i = s.unicodeScalars.startIndex
    let u = s.unicodeScalars
    while i < u.endIndex {
        let c = u[i], next = u.index(after: i) < u.endIndex ? u[u.index(after: i)] : nil
        if inString {
            out.unicodeScalars.append(c)
            if escaped { escaped = false } else if c == "\\" { escaped = true } else if c == "\"" { inString = false }
        } else if c == "/" && next == "/" {
            while i < u.endIndex && u[i] != "\n" { i = u.index(after: i) }
            continue
        } else if c == "/" && next == "*" {
            i = u.index(i, offsetBy: 2)
            while i < u.endIndex && !(u[i] == "*" && u.index(after: i) < u.endIndex && u[u.index(after: i)] == "/") { i = u.index(after: i) }
            i = i < u.endIndex ? u.index(i, offsetBy: 2) : i
            continue
        } else {
            if c == "\"" { inString = true }
            out.unicodeScalars.append(c)
        }
        i = u.index(after: i)
    }
    return out.replacingOccurrences(of: #",(\s*[}\]])"#, with: "$1", options: .regularExpression)
}

/// The commands an AI tool's JSON settings start: MCP servers, hooks, the status line and key helpers, wherever they
/// sit (Claude Code keeps a set per project). An MCP server reached by URL starts nothing here.
func jsonCommands(_ text: String, home: String) -> [Setting]? {
    let parsed = (try? JSONSerialization.jsonObject(with: Data(text.utf8))) ?? (try? JSONSerialization.jsonObject(with: Data(plainJSON(text).utf8)))
    guard let root = parsed else { return text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? [] : nil }
    let holders: Set = ["mcpServers", "servers", "context_servers", "mcp_servers", "hooks", "statusLine"]
    let helpers: Set = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"]
    var out: [Setting] = []
    func label(_ path: [String], _ holder: Int) -> String {
        let name = holder + 1 < path.count ? path[holder + 1] : ""
        let place = path.first == "projects" && path.count > 1 ? " in \(path[1])" : ""
        switch path[holder] {
        case "hooks": return "hook on \(name)" + place
        case "statusLine": return "status line" + place
        default: return "MCP server “\(name)”" + place
        }
    }
    func walk(_ v: Any, _ path: [String], _ holder: Int?) {
        guard path.count < 12 else { return }
        if let d = v as? [String: Any] {
            if let h = holder {
                let command = (d["command"] as? String).map { [$0] } ?? (d["command"] as? [Any])?.compactMap { $0 as? String }
                if let command, let program = command.first, !program.isEmpty {
                    let line = masked(command + ((d["args"] as? [Any])?.compactMap { $0 as? String } ?? [])).joined(separator: " ")
                    let what = path[h] == "hooks" ? "runs whenever the AI tool reaches that step" : "runs every time the AI tool starts"
                    let odd = oddCommand(([program] + command.dropFirst()).joined(separator: " "), home: home) ?? riskyLines(line).first?.why
                    out.append(Setting(text: label(path, h) + ": " + line, what: what + (odd.map { ", and it \($0)" } ?? ""), severity: odd == nil ? .medium : .high))
                }
            }
            for (k, x) in d.sorted(by: { $0.key < $1.key }) {
                if helpers.contains(k), let s = x as? String {
                    let odd = riskyLines(s).first?.why
                    out.append(Setting(text: k + ": " + masked([s]).joined(), what: "runs to fetch the AI tool's keys" + (odd.map { ", and it \($0)" } ?? ""), severity: odd == nil ? .medium : .high))
                }
                walk(x, path + [k], holder ?? (holders.contains(k) ? path.count : nil))
            }
        } else if let a = v as? [Any] {
            for (n, x) in a.enumerated() { walk(x, path + [String(n)], holder) }
        }
    }
    walk(root, [], nil)
    return out
}

/// Codex's config.toml: each [mcp_servers.name] command and args, and the notify command.
func tomlCommands(_ text: String, home: String) -> [Setting] {
    var table = "", out: [Setting] = [], servers: [(String, String, [String])] = []
    let strings = try! Regex(#""((?:[^"\\]|\\.)*)"|'([^']*)'"#)
    func values(_ v: String) -> [String] { v.matches(of: strings).map { String($0.output[1].substring ?? $0.output[2].substring ?? "") } }
    var lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }[...]
    while let line = lines.popFirst() {
        if line.isEmpty || line.hasPrefix("#") { continue }
        if line.hasPrefix("[") {
            table = line.trimmingCharacters(in: CharacterSet(charactersIn: "[] ")).replacingOccurrences(of: "\"", with: "")
            continue
        }
        guard let eq = line.firstIndex(of: "=") else { continue }
        let key = line[..<eq].trimmingCharacters(in: .whitespaces)
        var value = String(line[line.index(after: eq)...])
        if value.contains("[") && !value.contains("]") { while let more = lines.popFirst() { value += " " + more; if more.contains("]") { break } } }
        let parts = table.split(separator: ".")
        if parts.count == 2, parts[0] == "mcp_servers" {
            let name = String(parts[1])
            if let n = servers.firstIndex(where: { $0.0 == name }) {
                if key == "command" { servers[n].1 = values(value).first ?? "" } else if key == "args" { servers[n].2 = values(value) }
            } else {
                servers.append((name, key == "command" ? values(value).first ?? "" : "", key == "args" ? values(value) : []))
            }
        } else if table.isEmpty && key == "notify" {
            let cmd = values(value)
            let odd = cmd.isEmpty ? nil : oddCommand(cmd.joined(separator: " "), home: home)
            out.append(Setting(text: "notify: " + masked(cmd).joined(separator: " "), what: "runs whenever the AI tool finishes a step" + (odd.map { ", and it \($0)" } ?? ""), severity: odd == nil ? .medium : .high))
        }
    }
    for (name, command, args) in servers where !command.isEmpty {
        let odd = oddCommand(([command] + args).joined(separator: " "), home: home)
        out.append(Setting(text: "MCP server “\(name)”: " + masked([command] + args).joined(separator: " "),
                           what: "runs every time the AI tool starts" + (odd.map { ", and it \($0)" } ?? ""), severity: odd == nil ? .medium : .high))
    }
    return out
}

// MARK: Ways in

func meaningful(_ text: String) -> [String] {
    text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("#") }
}

/// Each key in an authorized_keys file, shown by its type, the end of the key and its comment.
func keySettings(_ text: String, root: Bool) -> [Setting] {
    meaningful(text).map { line in
        let words = line.split(separator: " ").map(String.init)
        let shown: String
        if let t = words.firstIndex(where: { $0.hasPrefix("ssh-") || $0.hasPrefix("ecdsa-") || $0.hasPrefix("sk-") }), t + 1 < words.count {
            shown = (words[..<t] + [words[t], "…" + words[t + 1].suffix(16)] + words[(t + 2)...]).joined(separator: " ")
        } else {
            shown = String(line.prefix(120))
        }
        return Setting(text: shown, what: root ? "lets whoever holds that key log in to this Mac as root over SSH"
                                               : "lets whoever holds that key log in to this Mac as you over SSH", severity: .high)
    }
}

/// The SSH server settings that change who gets in, or run a program at every login attempt.
func sshdSettings(_ text: String) -> [Setting] {
    meaningful(text).compactMap { line in
        let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" }).map(String.init)
        guard let key = words.first?.lowercased() else { return nil }
        let value = words.dropFirst().joined(separator: " ").lowercased()
        switch key {
        case "authorizedkeyscommand", "authorizedprincipalscommand":
            return Setting(text: line, what: "runs that program as root at every SSH login attempt", severity: .high)
        case "authorizedkeysfile", "authorizedprincipalsfile":
            return Setting(text: line, what: "changes where the SSH server looks for login keys", severity: .high)
        case "permitrootlogin" where value == "yes":
            return Setting(text: line, what: "lets root log in over SSH", severity: .high)
        case "permitemptypasswords" where value == "yes":
            return Setting(text: line, what: "lets accounts with no password log in over SSH", severity: .high)
        default: return nil
        }
    }
}

/// sudo's rules. #include and #includedir are rules, not comments.
func sudoSettings(_ text: String) -> [Setting] {
    text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.compactMap { line in
        let include = line.hasPrefix("#include") || line.hasPrefix("@include")
        guard !line.isEmpty, !line.hasPrefix("#") || include else { return nil }
        let squeezed = line.replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
        if line.contains("NOPASSWD") || line.contains("!authenticate") {
            return Setting(text: line, what: "lets someone use sudo without a password", severity: .high)
        }
        if include { return Setting(text: line, what: "reads more sudo rules from there", severity: .medium) }
        if line.hasPrefix("Defaults") {
            return line.contains("timestamp_timeout") ? Setting(text: line, what: "changes how long sudo remembers your password", severity: .medium)
                : Setting(text: line, what: "a sudo setting", severity: .low)
        }
        if ["root ALL = (ALL) ALL", "%admin ALL = (ALL) ALL", "root ALL=(ALL) ALL", "%admin ALL=(ALL) ALL"].contains(squeezed) {
            return Setting(text: line, what: "lets administrators use sudo", severity: .low)
        }
        return Setting(text: line, what: "gives someone sudo rights", severity: .medium)
    }
}

/// A password module line: Apple's own are expected, one from anywhere else sees every password typed there.
func pamSettings(_ text: String) -> [Setting] {
    meaningful(text).map { line in
        let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        let module = words.first { $0.contains(".so") } ?? ""
        let name = (module as NSString).lastPathComponent
        if module.hasPrefix("/") && !module.hasPrefix("/usr/lib/pam/") {
            let touchID = ["pam_reattach.so", "pam_watchid.so"].contains { name.hasPrefix($0) }
            return Setting(text: line, what: touchID ? "loads a password module from \((module as NSString).deletingLastPathComponent), to let Touch ID or a watch stand in for your password"
                                                     : "loads a password module from outside macOS, which sees every password typed there",
                           severity: touchID && ["/opt/homebrew/", "/usr/local/"].contains(where: module.hasPrefix) ? .medium : .high)
        }
        if name.hasPrefix("pam_permit.so") && words.first == "auth" && words.contains("sufficient") {
            return Setting(text: line, what: "lets anyone through without a password", severity: .high)
        }
        return Setting(text: line, what: name.hasPrefix("pam_tid.so") ? "lets Touch ID stand in for your password" : "one of macOS's own password checks", severity: .low)
    }
}

// MARK: Where traffic goes

/// Names the hosts file points somewhere: elsewhere is a redirect, nowhere a block.
func hostsSettings(_ text: String) -> [Setting] {
    let usual: Set = ["127.0.0.1 localhost", "255.255.255.255 broadcasthost", "::1 localhost", "fe80::1%lo0 localhost"]
    let watched = ["apple.com", "icloud.com", "mzstatic.com", "apple-cloudkit.com", "virustotal.com", "github.com", "githubusercontent.com", "objective-see.org"]
    var out: [Setting] = []
    for line in meaningful(text) {
        let words = (line.components(separatedBy: "#").first ?? "").split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let ip = words.first, words.count > 1 else { continue }
        for name in words.dropFirst() where !usual.contains(ip + " " + name) {
            let nowhere = ["0.0.0.0", "::", "::0", "::1"].contains(ip) || ip.hasPrefix("127.") || ip.hasPrefix("fe80::1%lo0")
            if !nowhere {
                out.append(Setting(text: ip + " " + name, what: "sends \(name) to \(ip) instead of its real address", severity: .high))
            } else {
                let key = watched.contains { name == $0 || name.hasSuffix("." + $0) }
                out.append(Setting(text: ip + " " + name, what: key ? "blocks \(name), which macOS or security tools need" : "blocks \(name)", severity: key ? .medium : .low))
            }
        }
    }
    return out
}

/// Proxies and DNS servers each network service uses, from macOS's network settings.
func networkSettings(_ prefs: [String: Any]) -> [Setting] {
    let known = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
                 "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"]
    func local(_ ip: String) -> Bool {
        known.contains(ip) || ["45.90.28.", "45.90.30.", "127.", "10.", "192.168.", "fd", "fe80:", "::1"].contains(where: ip.hasPrefix)
            || ip.range(of: #"^172\.(1[6-9]|2\d|3[01])\."#, options: .regularExpression) != nil
    }
    var out: [Setting] = []
    let services = (prefs["NetworkServices"] as? [String: Any] ?? [:]).sorted { $0.key < $1.key }
    for (_, value) in services {
        guard let s = value as? [String: Any], s["__INACTIVE__"] == nil else { continue }
        let name = s["UserDefinedName"] as? String ?? (s["Interface"] as? [String: Any])?["UserDefinedName"] as? String ?? "A network service"
        let px = s["Proxies"] as? [String: Any] ?? [:]
        func on(_ k: String) -> Bool { (px[k] as? NSNumber)?.intValue == 1 }
        for (flag, host, port, kind) in [("HTTPEnable", "HTTPProxy", "HTTPPort", "web proxy"), ("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "secure web proxy"),
                                         ("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "SOCKS proxy")] where on(flag) {
            let h = px[host] as? String ?? "?", p = (px[port] as? NSNumber).map { "\($0)" } ?? "?"
            let here = ["localhost", "::1"].contains(h) || h.hasPrefix("127.")
            out.append(Setting(text: "\(name): \(kind) \(h):\(p)", what: here ? "sends this Mac's web traffic through a program on this Mac"
                                                                               : "sends this Mac's web traffic through \(h)", severity: here ? .medium : .high))
        }
        if on("ProxyAutoConfigEnable"), let url = px["ProxyAutoConfigURLString"] as? String {
            out.append(Setting(text: "\(name): automatic proxy \(url)", what: "lets that file decide where this Mac's web traffic goes", severity: url.hasPrefix("file:") ? .medium : .high))
        }
        if on("ProxyAutoDiscoveryEnable") {
            out.append(Setting(text: "\(name): finds a proxy on its own", what: "lets the network you're on choose a proxy for your web traffic", severity: .medium))
        }
        if let dns = (s["DNS"] as? [String: Any])?["ServerAddresses"] as? [String], !dns.isEmpty {
            out.append(Setting(text: "\(name): DNS \(dns.joined(separator: ", "))", what: "decides which website each name you visit leads to",
                               severity: dns.allSatisfy(local) ? .low : .medium))
        }
    }
    return out
}

/// Certificates an administrator made trusted for every account on this Mac.
func trustSettings(_ d: [String: Any]) -> [Setting] {
    (d["trustList"] as? [String: Any] ?? [:]).keys.sorted().map {
        Setting(text: "certificate " + $0.prefix(16).uppercased(), what: "is trusted for every account on this Mac: whoever holds its key can read your encrypted web traffic. Keychain Access lists it under System, Certificates", severity: .high)
    }
}

// MARK: - The engine's side

/// Included Git settings files and Git hook folders, found at start and every half minute.
var gitIncludes: [String] = []
var gitHookDirs: [String] = []
/// When a program last changed proxies, DNS or trust with a command, which already said who: the settings file it
/// leads to is then no news.
var lastNetworkCommand = Date.distantPast

extension Engine {
    func findGit() { (gitIncludes, gitHookDirs) = gitLinks(home: homeDir, uid: cfg.uid) }

    func spot(of path: String) -> Spot? {
        if gitIncludes.contains(path) { return .git }
        return spotFiles(home: homeDir).first { $0.path == path }?.spot ?? spotFolderFile(path)
    }

    /// The words an alert about a spot uses: the rule, and what was changed.
    static func spotWords(_ path: String, _ spot: Spot, home: String) -> (rule: String, thing: String) {
        switch spot {
        case .git: return ("startup-changed", "your Git settings")
        case .ai:
            let tool = path.contains("/Claude/") ? "Claude's settings" : path.contains(".claude") || path.contains("ClaudeCode") ? "Claude Code's settings"
                : path.contains(".cursor") ? "Cursor's settings" : path.contains("/Code/") ? "VS Code's settings" : path.contains(".codeium") ? "Windsurf's settings"
                : path.contains(".gemini") ? "Gemini CLI's settings" : path.contains(".codex") ? "Codex's settings" : "an AI tool's settings"
            return ("startup-changed", tool)
        case .access:
            return ("backdoor-access", path.hasSuffix("authorized_keys") || path.hasSuffix("authorized_keys2") ? "the keys that can log in over SSH"
                    : path.contains("/pam.d/") ? "how macOS checks passwords" : path.contains("/ssh/") ? "the SSH server's settings" : "who can use sudo")
        case .network:
            return ("traffic-hijack", path == networkPrefs ? "your proxy or DNS settings" : path == adminTrust ? "the certificates every account trusts" : "where websites point")
        }
    }

    /// A change to a file of settings: the new ones, worst first. Apple's installers updating their own files are no news.
    func spotChange(_ p: Proc, _ path: String, _ spot: Spot, now: Date) -> Verdict? {
        guard !cfg.decoys.contains(path) else { return nil }                // bait of ours, read only by thieves
        guard let all = settings(path, spot, home: homeDir, uid: cfg.uid) else { return nil }
        let before = seenLines[path] ?? []
        seenLines[path] = Set(all.map(\.text))
        if spot == .git { findGit() }                                       // a new include or hook folder is watched from now on
        let new = all.filter { !before.contains($0.text) }
        guard !expected(p), let worst = new.max(by: { rank($0.severity) < rank($1.severity) }) else { return nil }
        let shown = path.hasPrefix(homeDir) ? "~/" + path.dropFirst(homeDir.count) : path
        let (rule, thing) = Self.spotWords(path, spot, home: homeDir)
        let configd = p.exe == "/usr/libexec/configd" || p.exe.isEmpty
        let who = configd ? "Something" : p.name
        var severity = worst.severity
        if spot == .network && now.timeIntervalSince(lastNetworkCommand) < 60 { severity = .low }   // its command was the alert
        let more = new.count > 1 ? " \(new.count - 1) more changed with it." : ""
        return Verdict(rule: rule, severity: severity, title: "\(who) changed \(thing)",
                       detail: "\(configd ? "A program" : p.exe) changed \(shown). The new setting “\(worst.text)” \(worst.what).\(more) If you didn't do this yourself, see it on Deadfall's Startup items page and take it out.",
                       freeze: false, target: path)
    }

    /// For the app's Startup items page: every watched setting there now.
    static func spotList(home: String, uid: uid_t) -> [[String: String]] {
        let links = gitLinks(home: home, uid: uid)
        return spotPaths(home: home, includes: links.includes).flatMap { path, spot in
            (settings(path, spot, home: home, uid: uid) ?? []).map { ["path": path, "spot": spot.rawValue, "text": $0.text, "what": $0.what, "severity": $0.severity.rawValue] }
        }
    }
}
