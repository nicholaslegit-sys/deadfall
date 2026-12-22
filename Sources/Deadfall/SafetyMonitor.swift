import Foundation
import CryptoKit
import AppKit
import Observation

/// Only a user-selected project is polled. Keep its baseline and lockfile hashes in memory.
@Observable @MainActor
final class ProjectMonitor {
    private(set) var folder: URL?
    private(set) var report: ProjectReview.Report?
    private(set) var changes = [String]()
    private(set) var watching = false
    private(set) var checking = false
    private(set) var packageStatus = ""
    private var baseline = [String: String]()
    private var task: Task<Void, Never>?

    func choose(_ url: URL) async {
        guard !checking, await SettingsLock.shared.unlock("review another project") else { return }
        stop()
        folder = url
        report = nil
        packageStatus = ""
        changes = []
        await refresh()
        baseline = report?.fingerprints ?? [:]
    }

    func refresh() async {
        guard let folder, !checking else { return }
        checking = true
        defer { checking = false }
        let next = await Task.detached { ProjectReview.review(folder) { hex(SHA256.hash(data: $0)) } }.value
        guard self.folder == folder else { return }
        report = next
        if watching {
            let diff = ChangeReview.changes(from: baseline, to: next.fingerprints)
            if !diff.isEmpty && diff != changes {
                packageStatus = ""
                notify("Project settings changed", "Review the agent, dependency or credential settings in Safety & recovery.", info: ["show": "safety"])
            }
            changes = diff
        }
    }

    func toggle() async {
        guard !checking, await SettingsLock.shared.unlock("change project monitoring") else { return }
        if watching { stop(); return }
        guard let report else { return }
        baseline = report.fingerprints
        watching = true
        task = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                do { try await Task.sleep(for: .seconds(30)) } catch { return }
            }
        }
    }

    private func stop() {
        task?.cancel()
        task = nil
        watching = false
        changes = []
    }

    func accept() async {
        guard let report, await SettingsLock.shared.unlock("accept project changes", always: true) else { return }
        baseline = report.fingerprints
        changes = []
        await refresh()
    }

    func verifyPackage() async {
        guard let folder, let expected = report?.fingerprints["package-lock.json"] else { return }
        let panel = NSOpenPanel()
        panel.prompt = "Verify npm archive"
        guard panel.runModal() == .OK, let file = panel.url else { return }
        packageStatus = "Checking the archive against this project’s lockfile…"
        let result = await Task.detached { () -> String in
            let lock = folder.appendingPathComponent("package-lock.json")
            guard let manifest = Analysis.plainBytes(lock.path, max: 4_000_001, follow: false),
                  hex(SHA256.hash(data: manifest)) == expected else { return "Lockfile changed or unavailable. Review it again." }
            guard let data = Analysis.plainBytes(file.path, max: 64 * 1024 * 1024 + 1, follow: false),
                  data.count <= 64 * 1024 * 1024, !data.isEmpty else { return "Choose a readable archive of at most 64 MiB." }
            let digest = "sha512-" + Data(SHA512.hash(data: data)).base64EncodedString()
            let matches = ChangeReview.packageMatches(lock: Data(manifest), integrity: digest)
            guard let first = matches.first else { return "No SHA-512 match in this lockfile. Check the package and version before installing." }
            return "Archive matches \(first.prefix(160)) in the selected lockfile. Verify the lockfile’s source before installing."
        }.value
        if self.folder == folder && report?.fingerprints["package-lock.json"] == expected { packageStatus = result }
    }
}

@Observable @MainActor
final class SafetyMonitor {
    let project = ProjectMonitor()
    private(set) var extensionChanges = [String]()
    private(set) var integrityStatus = ""
    private var baseline: [String: ExtensionState]? = UserDefaults.standard.data(forKey: "browserBaseline")
        .flatMap { try? JSONDecoder().decode([String: ExtensionState].self, from: $0) }
    private var running = false
    private var timer: Timer?
    private var lastIntegrity = Date.distantPast

    func start(_ model: AppModel) {
        timer = Timer.scheduledTimer(withTimeInterval: 120, repeats: true) { [weak model, weak self] _ in
            Task { @MainActor in if let model { await self?.check(model) } }
        }
        Task { await check(model) }
    }

    private func check(_ model: AppModel) async {
        guard !running else { return }
        running = true
        defer { running = false }
        if !model.drill.quiet {
            let extensions = await Task.detached { Audits.listBrowserExtensions() }.value
            model.audits.browserExtensions = extensions
            compare(extensions)
        }
        // Every tick while a problem shows, whatever the state, so the warning goes within minutes of the fix (turning
        // protection off and on), not half an hour later. Not while an update or Apply is putting a new copy in place:
        // half-swapped, it would look tampered with.
        let swapping = { Updates.shared.busy || model.protection.busy }
        if (Date().timeIntervalSince(lastIntegrity) > 1800 && model.protection.state == .on) || !integrityStatus.isEmpty,
           Bundle.main.bundlePath == "/Applications/Deadfall.app", !swapping() {
            let failures = await Task.detached { Integrity.local().filter { !$0.ok }.map(\.what) }.value
            guard !swapping() else { return }
            lastIntegrity = Date()
            let problem = failures.joined(separator: " ")
            if !problem.isEmpty && integrityStatus != problem {
                notify("Check Deadfall’s installation", "A local integrity check failed. Review Safety & recovery before approving changes.", critical: true, info: ["show": "safety"])
            }
            integrityStatus = problem
            model.protection.integrityProblem = problem.isEmpty ? nil : problem
        }
    }

    private func compare(_ extensions: [BrowserExtension]) {
        var current = [String: ExtensionState]()
        var changes = [String]()
        for item in extensions {
            let id = hex(SHA256.hash(data: Data(item.reviewID.utf8)))
            current[id] = item.reviewState
            if let baseline {
                let diff = baseline[id].map { item.reviewState.changes(since: $0) } ?? ["New extension"]
                if !diff.isEmpty { changes.append("\(item.browser) • \(item.name.prefix(80)) — \(diff.joined(separator: ", "))") }
            }
        }
        if baseline == nil && !current.isEmpty { save(current) }
        if !changes.isEmpty && extensionChanges != changes {
            notify("Browser extensions changed", "Review new extensions, permissions or publisher metadata.", info: ["show": "browsers"])
        }
        extensionChanges = changes
    }

    func acknowledge(_ items: [BrowserExtension]) async {
        guard await SettingsLock.shared.unlock("accept extension changes", always: true) else { return }
        var next = baseline ?? [:]
        for item in items { next[hex(SHA256.hash(data: Data(item.reviewID.utf8)))] = item.reviewState }
        save(next)
        extensionChanges = []
    }

    private func save(_ state: [String: ExtensionState]) {
        baseline = state
        UserDefaults.standard.set(try? JSONEncoder().encode(state), forKey: "browserBaseline")
    }
}
