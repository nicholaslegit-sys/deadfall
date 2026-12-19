import Foundation

/// Only compare observations of the same executable path near a catch. A connection by itself
/// does not prove a transfer. Do not infer ownership from a reused PID or process name.
enum ActivityReview {
    struct Signal {
        let path: String, time: Date, label: String
    }

    static func nearby(path: String, time: Date, signals: [Signal]) -> [String] {
        guard path.hasPrefix("/"), time != .distantPast else { return [] }
        let candidates = signals.filter { $0.path == path && abs($0.time.timeIntervalSince(time)) <= 120 }
        var seen = Set<String>()
        return candidates.sorted { $0.time < $1.time }.compactMap {
            seen.insert($0.label).inserted ? $0.label : nil
        }
    }
}

/// A passive review of a chosen project. Never start a package manager, evaluate a hook, read
/// environment secrets, or include arbitrary configuration values in the report.
enum ProjectReview {
    static let files = ["package.json", "package-lock.json", "requirements.txt", "pyproject.toml",
                        ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".vscode/tasks.json",
                        ".claude/settings.json", ".claude/settings.local.json", ".codex/config.toml",
                        ".vscode/settings.json", ".windsurf/mcp_config.json", ".gemini/settings.json"]
    struct Report {
        var checked = 0
        var fingerprints = [String: String]()
        var warnings = [String]()
    }

    static func review(_ folder: URL, fingerprint: (Data) -> String = { _ in "" }) -> Report {
        var report = Report()
        let root = folder.resolvingSymlinksInPath().standardizedFileURL
        for name in files {
            let url = root.appendingPathComponent(name)
            do {
                let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
                guard values.isSymbolicLink != true, values.isRegularFile == true,
                      url.resolvingSymlinksInPath().path == url.path, let size = values.fileSize, size <= 4_000_000
                else { report.warnings.append("\(name) skipped. Check links, file type and size."); continue }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: 4_000_001) ?? Data()
                guard data.count == size, let content = String(data: data, encoding: .utf8) else {
                    report.warnings.append("\(name) couldn't be read completely.")
                    continue
                }
                report.fingerprints[name] = fingerprint(data)
                // Not npm's lockfile: it's generated, holds no key=value secrets, and can be megabytes the pattern takes
                // seconds over, every 30 seconds while a project is watched.
                if name != "package-lock.json", ChangeReview.credentialWarning(content) {
                    report.warnings.append("\(name) — Possible embedded credential. Verify locally and rotate any exposed values.")
                }
                report.warnings += inspect(name, content)
                report.checked += 1
            } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
                continue
            } catch {
                report.warnings.append("\(name) couldn't be inspected.")
            }
        }
        // For environment and auth files read permission metadata only.
        for name in [".env", ".env.local", ".env.production", ".npmrc", ".pypirc"] {
            let path = root.appendingPathComponent(name).path
            guard let attr = try? FileManager.default.attributesOfItem(atPath: path),
                  attr[.type] as? FileAttributeType == .typeRegular,
                  let mode = attr[.posixPermissions] as? Int else { continue }
            report.fingerprints[name] = String(mode)
            if mode & 0o044 != 0 { report.warnings.append("\(name) — Group or other users have read permission. Check for exposed credentials.") }
            report.checked += 1
        }
        return report
    }

    static func inspect(_ name: String, _ content: String) -> [String] {
        var advice = [String]()
        // Only the three text formats need lines: a lockfile's 100k of them would be split every 30 s for nothing.
        var lines: [String] { content.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.hasPrefix("#") && !$0.isEmpty } }
        switch name {
        case "requirements.txt":
            if lines.contains(where: { !$0.contains("==") || $0.contains("://") || $0.hasPrefix("-") }) {
                advice.append("Review unpinned requirements, external sources and installer options.")
            }
        case "pyproject.toml":
            if lines.contains(where: { $0.hasPrefix("build-backend") || $0.hasPrefix("backend-path") }) {
                advice.append("Check the build backend before installing this project.")
            }
        case ".codex/config.toml":
            if lines.contains(where: { $0.contains("approval_policy") && $0.contains("never") }) {
                advice.append("Agent approval prompts are disabled.")
            }
            if lines.contains(where: { $0.contains("mcp_servers") || $0.contains("hooks") || $0.contains("danger-full-access") }) {
                advice.append("Review agent tools, hooks and sandbox permissions before trusting this project.")
            }
        default:
            guard let object = try? JSONSerialization.jsonObject(with: Data(content.utf8)) as? [String: Any] else {
                return ["\(name) couldn't be parsed as JSON. Review it manually."]
            }
            switch name {
            case "package.json":
                let scripts = object["scripts"] as? [String: Any] ?? [:]
                let hooks = ["preinstall", "install", "postinstall", "prepare", "prepublish"].filter { scripts[$0] != nil }
                if !hooks.isEmpty { advice.append("Review automatic scripts before install (\(hooks.joined(separator: ", "))).") }
                for key in ["dependencies", "devDependencies", "optionalDependencies"] {
                    if let deps = object[key] as? [String: String],
                       deps.values.contains(where: { $0.contains(":") || $0.contains("/") || $0 == "*" }) {
                        advice.append("Review external sources or wildcard versions in \(key).")
                    }
                }
            case "package-lock.json":
                if let packages = object["packages"] as? [String: [String: Any]] {
                    let count = packages.values.filter { $0["hasInstallScript"] as? Bool == true }.count
                    if count > 0 { advice.append("Packages declaring install scripts: \(count). Review the lockfile before installing.") }
                    if packages.values.contains(where: { ($0["resolved"] as? String)?.hasPrefix("https://") == true && $0["integrity"] == nil }) {
                        advice.append("Some downloaded packages have no integrity value.")
                    }
                } else { advice.append("Package entries unavailable. Review this lockfile manually.") }
            case ".vscode/tasks.json":
                if let tasks = object["tasks"] as? [[String: Any]], tasks.contains(where: {
                    ($0["runOptions"] as? [String: Any])?["runOn"] as? String == "folderOpen"
                }) { advice.append("A task requests execution when the workspace opens.") }
            default:
                advice += ChangeReview.mcpWarnings(object)
                for key in ["servers", "mcpServers", "hooks", "permissions", "enableAllProjectMcpServers"] where object[key] != nil {
                    advice.append("Review \(key) before granting this project access to your tools.")
                }
            }
        }
        return advice.map { "\(name) — \($0)" }
    }
}

enum RecoveryCopy {
    enum Failure: LocalizedError {
        case invalidFile, mismatch
        var errorDescription: String? {
            switch self {
            case .invalidFile: return "Choose a readable regular file, excluding links and folders."
            case .mismatch: return "The copy did not match the source."
            }
        }
    }

    /// Keep the original and existing backups untouched, including on failure. Never execute the result.
    static func restore(_ source: URL, into folder: URL, hash: (URL) -> String?) throws -> URL {
        let fm = FileManager.default
        func regular(_ file: URL) throws -> Bool {
            try fm.attributesOfItem(atPath: file.path)[.type] as? FileAttributeType == .typeRegular
        }
        guard try regular(source), let expected = hash(source) else { throw Failure.invalidFile }
        let destination = folder.appendingPathComponent("Recovered-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: destination, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let copy = destination.appendingPathComponent(source.lastPathComponent)
        do {
            try fm.copyItem(at: source, to: copy)
            guard try regular(copy), hash(copy) == expected else { throw Failure.mismatch }
            return copy
        } catch {
            try? fm.removeItem(at: copy)
            _ = rmdir(destination.path)
            throw error
        }
    }
}
