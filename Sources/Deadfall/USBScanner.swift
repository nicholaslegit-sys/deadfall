import Foundation
import Observation

/// Run only one removable media scan at a time. Keep its results independent of the
/// user's scan, including the daily scan timestamp and any findings awaiting review.
@Observable @MainActor
final class USBScanner {
    struct Result: Identifiable {
        let id = UUID()
        let title: String
        let details: [String]
        let findings: [Finding]
    }

    var enabled = UserDefaults.standard.bool(forKey: "scanUSB") {
        didSet {
            UserDefaults.standard.set(enabled, forKey: "scanUSB")
            if !enabled { queue.removeAll(); stop() }
        }
    }
    private(set) var active: USBVolume?
    private(set) var results = [Result]()
    private var queue = [USBVolume]()
    private var token: Engine.Cancel?

    nonisolated private static func identify(_ path: String) -> USBVolume? {
        let info = sh("/usr/sbin/diskutil", ["info", "-plist", path])
        guard info.ok, let data = try? PropertyListSerialization.propertyList(from: Data(info.out.utf8), format: nil) as? [String: Any] else { return nil }
        return USBVolume(path: path, properties: data)
    }

    func mounted(_ url: URL) async {
        guard enabled, url.path.hasPrefix("/Volumes/"),
              let values = try? url.resourceValues(forKeys: [.volumeIsLocalKey]), values.volumeIsLocal == true else { return }
        let item = await Task.detached { Self.identify(url.path) }.value
        guard let item, enabled, active != item, !queue.contains(item) else { return }
        queue.append(item)
        next()
    }

    func unmounted(_ url: URL) {
        queue.removeAll { $0.path == url.path }
        if active?.path == url.path { stop() }
    }

    func stop() { token?.set() }
    func clear() { results.removeAll() }

    private func next() {
        guard enabled, active == nil, !queue.isEmpty else { return }
        let volume = queue.removeFirst()
        active = volume
        let cancel = Engine.Cancel()
        token = cancel
        let clam = UserDefaults.standard.bool(forKey: "includeClamAV")
        Task {
            defer { active = nil; token = nil; next() }
            let result = await Task.detached { () -> Result in
                let name = (volume.path as NSString).lastPathComponent
                let stopped = Result(title: "\(name) • Scan interrupted", details: ["Check the drive and rescan before opening files."], findings: [])
                guard !cancel.isSet, Self.identify(volume.path) == volume else { return stopped }
                let url = URL(fileURLWithPath: volume.path)
                let scan = await Engine.scan([url], deepApps: true, clamAV: clam, cancel: cancel) { _ in }
                guard !cancel.isSet, Self.identify(volume.path) == volume else { return stopped }
                let count = scan.findings.filter { $0.severity >= .medium }.count
                let summary = ScanCoverage.result(threats: count, files: scan.stats.candidates, coverage: scan.stats.coverage)
                return Result(title: "\(name) • \(summary)", details: scan.stats.coverage.notes, findings: scan.findings)
            }.value
            results.insert(result, at: 0)
            results = Array(results.prefix(10))
            notify("USB scan", result.title, critical: result.findings.contains { $0.severity == .critical }, info: ["show": "scan"])
        }
    }
}
