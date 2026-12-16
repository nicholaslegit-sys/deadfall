import Foundation

/// The local view can reference paths. The export below is built from a closed vocabulary
/// and per-report numbers, never by trying to strip sensitive substrings from a full log.
enum ActivityTimeline {
    enum Category: String, Codable {
        case credentials, encryption, startup, software, tampering, transfer, other, connection
        init(rule: String) {
            switch rule {
            case "decoy", "guarded-file", "browser-credentials", "browser-key", "fake-password-prompt", "password-check", "notes-grab": self = .credentials
            case "ransomware", "backup-wipe": self = .encryption
            case "startup-changed", "backdoor-access", "persistence", "startup": self = .startup
            case "loader", "first-run", "xprotect": self = .software
            case "tamper", "wallet-changed": self = .tampering
            case "archive-upload": self = .transfer
            default: self = .other
            }
        }

        var advice: String {
            switch self {
            case .credentials: return "Review session access and revoke exposed credentials from a trusted device."
            case .encryption: return "Check affected files and verify an offline backup before recovering."
            case .startup: return "Inspect new startup items and the developer that installed them."
            case .software: return "Verify the source, signing identity and recent downloads."
            case .tampering: return "Check signatures and permissions before authorizing any changes."
            case .transfer: return "Review network history and consider isolating this Mac."
            case .connection: return "A sampled connection alone cannot establish what was sent."
            case .other: return "Review the original catch and the program that started it."
            }
        }
    }

    enum Outcome: String, Codable {
        case frozen, ended, alert, resumed, failed, observed, other
        init(_ value: String) {
            switch value {
            case "ended", "auto-ended": self = .ended
            case "resumed": self = .resumed
            case "frozen": self = .frozen
            case "freeze-failed": self = .failed
            case "alert": self = .alert
            default: self = .other
            }
        }
    }

    struct Event: Identifiable {
        let id: String
        let date: Date
        let path: String
        let title: String
        let category: Category
        let outcome: Outcome
        var critical = false
        var related = Set<String>()
    }

    struct Context {
        let categories: Set<Category>
        let programs: Set<String>
        let previous: Int
        let highPriority: Bool
        let network: Bool
        var explanation: String {
            let label = highPriority ? "Review now" : "Review"
            let repeated = previous == 0 ? "" : " • \(previous) earlier catches at this path"
            let activity = network ? " • connection observed" : ""
            return "\(label) • \(categories.count) types of activity across \(programs.count) executable paths\(repeated)\(activity)"
        }
    }

    static func context(for event: Event, among events: [Event]) -> Context {
        var categories: Set<Category> = [event.category], programs = Set<String>()
        var previous = 0, network = false
        let linked = event.related.union([event.path]).filter { $0.hasPrefix("/") }
        for candidate in events where candidate.path.hasPrefix("/") {
            let elapsed = event.date.timeIntervalSince(candidate.date)
            if elapsed > 0, candidate.category != .connection, candidate.path == event.path { previous += 1 }
            guard abs(elapsed) <= 120, linked.contains(candidate.path) || candidate.related.contains(event.path) && event.path.hasPrefix("/") else { continue }
            programs.insert(candidate.path)
            if candidate.category == .connection { network = true }
            else { categories.insert(candidate.category) }
        }
        let priority = event.critical || event.outcome == .failed || categories.count >= 2
        return Context(categories: categories, programs: programs, previous: previous, highPriority: priority, network: network)
    }

    private struct Row: Encodable {
        let minute: Int
        let program: Int?
        let category: Category
        let outcome: Outcome
        let critical: Bool
        let linkedPrograms: [Int]
    }

    static func report(_ events: [Event]) throws -> Data {
        let ordered = events.sorted { $0.date < $1.date }
        let start = ordered.first?.date ?? .now
        var ids = [String: Int]()
        for event in ordered where event.path.hasPrefix("/") && ids[event.path] == nil {
            ids[event.path] = ids.count + 1
        }
        let rows = ordered.map { event in
            Row(minute: Int(event.date.timeIntervalSince(start) / 60), program: ids[event.path],
                category: event.category, outcome: event.outcome, critical: event.critical,
                linkedPrograms: event.related.compactMap { ids[$0] }.sorted())
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(rows)
    }
}
