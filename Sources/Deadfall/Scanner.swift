import Foundation
import Observation

@Observable @MainActor
final class Scanner {
    enum Kind: String, Codable {
        case quick = "Quick scan", full = "Full scan", folder = "Folder scan", downloads = "New download"

        var roots: [URL] {
            let h = Paths.home
            switch self {
            case .quick:
                return [h.appending(path: "Downloads"), h.appending(path: "Desktop"), URL(fileURLWithPath: "/Applications"),
                        h.appending(path: "Applications"), h.appending(path: "Library/LaunchAgents"),
                        URL(fileURLWithPath: "/Library/LaunchAgents"), URL(fileURLWithPath: "/Library/LaunchDaemons"),
                        URL(fileURLWithPath: "/Library/PrivilegedHelperTools"), URL(fileURLWithPath: "/Users/Shared"),
                        URL(fileURLWithPath: "/private/tmp")]
            case .full:
                return [h, URL(fileURLWithPath: "/Applications"), URL(fileURLWithPath: "/Library"),
                        URL(fileURLWithPath: "/usr/local"), URL(fileURLWithPath: "/Users/Shared"), URL(fileURLWithPath: "/private/tmp")]
            case .folder, .downloads: return []
            }
        }
    }

    struct Summary: Codable {
        var kind: Kind
        var date: Date
        var files: Int
        var threats: Int
        var seconds: Double
        var coverage: ScanCoverage?  // nil for summaries saved before coverage was recorded

        var result: String { ScanCoverage.result(threats: threats, files: files, coverage: coverage) }
    }

    var running = false
    var cancelled = false
    var kind = Kind.quick
    var stats = ScanStats()
    var findings: [Finding] = []
    var includeClamAV = UserDefaults.standard.bool(forKey: "includeClamAV") {
        didSet { UserDefaults.standard.set(includeClamAV, forKey: "includeClamAV") }
    }
    var last: Summary? = UserDefaults.standard.data(forKey: "lastScan").flatMap { try? JSONDecoder().decode(Summary.self, from: $0) }
    /// How much the file memory holds, refreshed after each scan rather than queried on every redraw.
    var memory = (files: Store.shared.fileCount, bytes: Store.shared.diskSize)
    private var cancel = Engine.Cancel()

    func start(_ kind: Kind, folder: URL? = nil) {
        // Not during the fire drill: it would list the drill's test malware as yours.
        guard !running, AppModel.current?.drill.running != true else { return }
        let roots = folder.map { [$0] } ?? kind.roots
        running = true
        cancelled = false
        self.kind = kind
        findings = []
        stats = ScanStats()
        cancel = Engine.Cancel()
        let token = cancel, deep = kind != .quick, clam = includeClamAV, live = kind == .quick && folder == nil
        let began = Date()
        Task.detached {
            let roots = live ? roots + Self.livePrograms(outside: roots) : roots
            let result = await Engine.scan(roots, deepApps: deep, clamAV: clam, cancel: token) { s in
                Task { @MainActor in if self.running && self.cancel === token { self.stats = s } }
            }
            await MainActor.run {
                self.findings = result.findings
                Telemetry.shared.found(result.findings)
                self.stats = result.stats
                self.running = false
                self.memory = (Store.shared.fileCount, Store.shared.diskSize)
                guard !token.isSet else { self.cancelled = true; return }
                let summary = Summary(kind: kind, date: .now, files: result.stats.candidates,
                                      threats: result.findings.filter { $0.severity >= .medium }.count,
                                      seconds: Date().timeIntervalSince(began), coverage: result.stats.coverage)
                self.last = summary
                UserDefaults.standard.set(try? JSONEncoder().encode(summary), forKey: "lastScan")
            }
        }
    }

    func stop() { cancel.set() }

    /// Programs running now or set to start on their own that live outside the quick-scan folders.
    /// Malware hides in ~/Library and dot-folders, which a quick scan doesn't walk, but it has to run to do harm.
    nonisolated static func livePrograms(outside roots: [URL]) -> [URL] {
        var pids = [Int32](repeating: 0, count: 8192)
        let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        var paths = Set(pids.prefix(Int(max(n, 0))).map(processPath))
        paths.formUnion(Audits.listStartupItems().map(\.program))
        let sealed = ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/", "/Library/Apple/"]
        let covered = roots.map { Engine.rootPath($0) + "/" } + sealed
        return paths.filter { $0.hasPrefix("/") && !covered.contains(where: $0.hasPrefix) }.sorted().map(URL.init(fileURLWithPath:))
    }

    func dismiss(_ f: Finding) { findings.removeAll { $0.id == f.id } }

    func ignore(_ f: Finding) {
        if let h = f.sha256.flatMap(Data.init(hex:)) ?? digest(f.path) { Store.shared.ignore(h) }
        dismiss(f)
    }
}

// MARK: - Quarantine

/// Quarantined files are moved into Deadfall's folder and stripped of all permissions,
/// so they can't be opened or run until restored.
@Observable @MainActor
final class Quarantine {
    struct Item: Identifiable, Codable {
        var id = UUID()
        var original: String
        var stored: String
        var detection: String
        var date: Date
        var permissions: Int
    }

    var items: [Item] = []
    private let index = Paths.quarantine.appending(path: "index.json")

    init() {
        try? FileManager.default.createDirectory(at: Paths.quarantine, withIntermediateDirectories: true)
        items = (try? JSONDecoder().decode([Item].self, from: Data(contentsOf: index))) ?? []
    }

    private func save() { try? JSONEncoder().encode(items).write(to: index) }

    func add(_ f: Finding) throws {
        let fm = FileManager.default
        let src = URL(fileURLWithPath: f.path)
        let perms = (try? fm.attributesOfItem(atPath: f.path)[.posixPermissions] as? Int) ?? 0o644
        let dir = Paths.quarantine.appending(path: UUID().uuidString)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let dest = dir.appending(path: src.lastPathComponent)
        try fm.moveItem(at: src, to: dest)
        try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: dest.path)
        items.insert(Item(original: f.path, stored: dest.path, detection: f.name, date: .now, permissions: perms), at: 0)
        save()
    }

    func restore(_ item: Item) throws {
        let fm = FileManager.default
        try fm.setAttributes([.posixPermissions: item.permissions], ofItemAtPath: item.stored)
        try fm.createDirectory(at: URL(fileURLWithPath: item.original).deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.moveItem(atPath: item.stored, toPath: item.original)
        try? fm.removeItem(at: URL(fileURLWithPath: item.stored).deletingLastPathComponent())
        if let h = digest(item.original) { Store.shared.ignore(h) }
        items.removeAll { $0.id == item.id }
        save()
    }

    func delete(_ item: Item) throws {
        let fm = FileManager.default
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: item.stored)
        try fm.removeItem(at: URL(fileURLWithPath: item.stored).deletingLastPathComponent())
        items.removeAll { $0.id == item.id }
        save()
    }
}
