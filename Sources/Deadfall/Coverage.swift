import Foundation

/// A saved scan needs enough information to distinguish missing evidence from a negative result.
/// Counts only. No file names or paths are added to preferences.
struct ScanCoverage: Codable, Equatable, Sendable {
    var unavailableYARA = false
    var unavailableClam = false
    var accessErrors = 0
    var missedYARA = 0
    var missedClam = 0
    var cloud = 0
    var large = 0
    var hashOnly = 0
    /// Optional so scans saved before it still load.
    var guarded: Int?

    var incomplete: Bool {
        unavailableYARA || unavailableClam || accessErrors > 0 || missedYARA > 0 || missedClam > 0
    }

    var notes: [String] {
        var result = [String]()
        if unavailableYARA { result.append("YARA or its rules were unavailable. Check Threat database and scan again.") }
        if unavailableClam { result.append("ClamAV was requested but unavailable. Check its installation.") }
        if accessErrors > 0 { result.append("Files or folders Deadfall couldn't read: \(accessErrors). Check access and retry.") }
        if missedYARA > 0 { result.append("Distinct files YARA couldn't check: \(missedYARA).") }
        if missedClam > 0 { result.append("Distinct files ClamAV couldn't check: \(missedClam).") }
        if large > 0 { result.append("Over the 200 MB scan limit: \(large).") }
        if hashOnly > 0 { result.append("Over the 32 MB YARA limit: \(hashOnly).") }
        if let guarded { result.append("In places you guard, checked by fingerprint only: \(guarded).") }
        if cloud > 0 { result.append("Only in iCloud, skipped: \(cloud).") }
        return result
    }

    static func result(threats: Int, files: Int, coverage: Self?) -> String {
        if threats > 0 { return threats == 1 ? "1 threat detected" : "\(threats) threats detected" }
        guard let coverage else { return "Coverage unknown" }
        if coverage.incomplete { return "Scan incomplete" }
        if files == 0 { return "No eligible files" }
        return coverage.notes.isEmpty ? "No threats detected" : "No threats in checked files"
    }
}

enum MonitorMode: Equatable {
    case learning, alert, freeze, timed, end, unknown

    init(response: String?, learning: Bool) {
        switch response {
        case nil: self = .unknown
        case _ where learning: self = .learning
        case "alert": self = .alert
        case "ask": self = .freeze
        case "askThenEnd": self = .timed
        case "end": self = .end
        default: self = .unknown
        }
    }

    var headline: String {
        switch self {
        case .learning: return "Learning mode. Alerts only."
        case .alert: return "Monitoring. Alerts only."
        case .unknown: return "Response mode unconfirmed."
        default: return "Real-time monitoring active."
        }
    }

    var label: String {
        switch self {
        case .learning, .alert: return "Alerts"
        case .freeze: return "Freezes"
        case .timed: return "Freezes, then ends"
        case .end: return "Ends"
        case .unknown: return "Unconfirmed"
        }
    }

    var detail: String {
        switch self {
        case .learning, .alert: return "The helper reports suspicious activity without stopping the program."
        case .unknown: return "Check real-time protection and reapply your settings."
        case .freeze: return "The helper tries to pause suspicious programs after detection and asks you what to do."
        case .timed: return "The helper tries to pause suspicious programs and ends them if you don't respond in time."
        case .end: return "The helper tries to end suspicious programs as soon as it detects them."
        }
    }
}

/// Aggregate drill measurements only. Never store names, sample contents or network activity.
struct DrillMetrics: Codable, Equatable {
    let detected, blocked, missed, skipped: Int
    var attempted: Int { detected + blocked + missed }
    var observedPercent: Int? {
        attempted > 0 ? Int((Double(detected + blocked) * 100 / Double(attempted)).rounded()) : nil
    }

    /// Nearest-rank percentile across successful synthetic containment measurements.
    static func milliseconds(_ samples: [Int], percentile: Int) -> Int? {
        let valid = samples.filter { $0 >= 0 }.sorted()
        guard !valid.isEmpty, (1...100).contains(percentile) else { return nil }
        return valid[(valid.count * percentile - 1) / 100]
    }
}
