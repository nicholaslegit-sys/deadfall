import Foundation

/// A baseline is only acknowledged from the app. An unexpected change stays visible on every check.
enum ChangeReview {
    static func changes(from baseline: [String: String], to current: [String: String]) -> [String] {
        Set(baseline.keys).union(current.keys).sorted().compactMap { name in
            guard baseline[name] != current[name] else { return nil }
            return (baseline[name] == nil ? "Added " : current[name] == nil ? "Removed " : "Changed ") + name
        }
    }

    /// Only the category leaves the parser. Skip variable references, placeholders and short values.
    static func credentialWarning(_ content: String) -> Bool {
        content.contains("-----BEGIN PRIVATE KEY-----") ||
        content.range(of: #"(?im)(?:^|[\s"'{,])(?:[a-z0-9_]*_)?(?:token|api[_-]?key|password|secret|access[_-]?key|authToken)["']?\s*[:=]\s*["']?[a-zA-Z0-9_+./=-]{16,}"#,
                      options: .regularExpression) != nil
    }

    static func mcpWarnings(_ config: [String: Any]) -> [String] {
        var flags = Set<String>()
        for group in ["servers", "mcpServers"] {
            guard let servers = config[group] as? [String: Any] else { continue }
            for case let server as [String: Any] in servers.values {
                if server["command"] != nil { flags.insert("An MCP server can launch a local process.") }
                if let raw = server["url"] as? String {
                    flags.insert("An MCP server can send requests to a remote endpoint.")
                    if URL(string: raw)?.scheme?.lowercased() != "https" { flags.insert("An MCP endpoint does not specify HTTPS.") }
                }
                if server["env"] != nil || server["headers"] != nil {
                    flags.insert("Review credentials or environment values supplied to MCP servers.")
                }
                if (server["autoApprove"] as? [String])?.isEmpty == false {
                    flags.insert("An MCP server has tools approved in advance.")
                }
            }
        }
        if config["enableAllProjectMcpServers"] as? Bool == true {
            flags.insert("All project MCP servers are enabled automatically.")
        }
        if let permissions = config["permissions"] as? [String: Any] {
            if let mode = permissions["defaultMode"] as? String, ["bypassPermissions", "acceptEdits"].contains(mode) {
                flags.insert("This agent can perform operations without individual approval.")
            }
            if let allow = permissions["allow"] as? [String], allow.contains(where: { $0 == "*" || $0.contains("Bash(*)") }) {
                flags.insert("Broad command execution is allowed.")
            }
        }
        return flags.sorted()
    }

    static func scam(_ content: String) -> String? {
        guard content.utf8.count < 20000 else { return nil }
        // Mail and web pages write "don’t" with a curly apostrophe.
        let text = content.lowercased().replacingOccurrences(of: "\u{2019}", with: "'").split(whereSeparator: \.isWhitespace).joined(separator: " ")
        func mentions(_ words: [String]) -> Bool { words.contains(where: text.contains) }
        if mentions(["verify you are human", "prove you're human", "captcha", "verification step"]),
           mentions(["terminal", "command + space", "⌘ + space", "spotlight"]),
           mentions(["paste", "⌘v", "command + v"]) {
            return "Verification instructions ask you to paste into a system tool. Close the page and visit the site directly."
        }
        if mentions(["apple id password", "mac password", "mac login password", "recovery phrase", "seed phrase", "verification code"]),
           mentions(["send us", "reply with", "share your", "paste your", "send me"]),
           !mentions(["never share", "do not share", "don't share", "never ask"]) {
            return "Someone is requesting a password, code or recovery phrase. Verify the request independently."
        }
        return nil
    }

    static func acceptsRuleAsset(_ link: URL, digest: String, actual: String) -> Bool {
        link.scheme == "https" && link.host == "github.com" && link.user == nil && link.password == nil
            && link.port == nil && link.path.hasPrefix("/YARAHQ/yara-forge/releases/download/")
            && link.lastPathComponent == "yara-forge-rules-core.zip" && actual.utf8.count == 64
            && actual.allSatisfy(\.isHexDigit) && digest == "sha256:" + actual
    }

    static func packageMatches(lock: Data, integrity: String) -> [String] {
        guard let root = try? JSONSerialization.jsonObject(with: lock) as? [String: Any],
              let packages = root["packages"] as? [String: [String: Any]], integrity.hasPrefix("sha512-"),
              Data(base64Encoded: String(integrity.dropFirst(7)))?.count == 64 else { return [] }
        return packages.compactMap { name, value -> String? in
            guard !name.isEmpty, let expected = value["integrity"] as? String,
                  expected.split(separator: " ").contains(Substring(integrity)) else { return nil }
            return name
        }.sorted()
    }
}

struct ExtensionState: Codable, Equatable {
    var permissions: Set<String>
    var author: String
    var updateSource: String
    var enabled: Bool

    func changes(since previous: Self) -> [String] {
        var items = [String]()
        let added = permissions.subtracting(previous.permissions)
        if !added.isEmpty { items.append("New permissions or site access (\(added.count))") }
        if author != previous.author { items.append("Declared author changed") }
        if updateSource != previous.updateSource { items.append("Update source changed") }
        if enabled && !previous.enabled { items.append("Enabled again") }
        return items
    }
}
