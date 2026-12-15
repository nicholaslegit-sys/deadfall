import AppKit

/// Removes an app with what it left on this Mac, the way AppCleaner does: its launchd helpers, settings, caches and
/// containers. Everything goes to the Trash, so it can be put back until the Trash is emptied.
enum Uninstall {
    struct Item: Identifiable, Hashable, Sendable {
        var id: String { path }
        let path: String
        let why: String
        var size: Int64 = 0
        var sure = true             // named by the app's ID; false when only its name matches, or it's a shared space
        var job: String? = nil      // a launchd job to stop first: "system/label" or "gui/uid/label"
        /// Moving it needs your password: its folder isn't yours to change.
        var admin: Bool { !FileManager.default.isWritableFile(atPath: (path as NSString).deletingLastPathComponent) }
    }

    /// Why Deadfall won't remove this app, if it won't.
    nonisolated static func refusal(app: URL, bundleID: String, signer: Analysis.Signer) -> String? {
        let path = app.standardizedFileURL.path
        if signer == .apple || path.hasPrefix("/System/") { return "It's part of macOS, so Deadfall leaves it alone." }
        if path == Bundle.main.bundleURL.standardizedFileURL.path || bundleID == "local.deadfall.app" {
            return "Deadfall removes itself from Settings › About › Uninstall Deadfall, helper and all. Dragging it to the Trash would leave its helper running as root."
        }
        return nil
    }

    /// The app, its launchd helpers, and the files named after its bundle ID (or, unticked, its name) in both Libraries.
    /// `team`: the app's developer. `claimed`: another app on this Mac has the same bundle ID, so files named after it may
    /// be that app's: an app can claim any ID it likes.
    /// A signature that ties its team to a developer Apple knows. Any other can carry a team copied from someone else's.
    nonisolated static func vouched(_ s: Analysis.Signer) -> Bool {
        switch s {
        case .appStore, .developerID, .development: true
        default: false
        }
    }

    nonisolated static func leftovers(app: URL, bundleID id: String, name: String, helpers: [Analysis.Helper], groups: [String],
                                      team: String? = nil, claimed: Bool = false,
                                      home: String = Paths.home.path, system: String = "/Library") -> [Item] {
        let fm = FileManager.default, appPath = app.standardizedFileURL.path
        var out = [Item(path: appPath, why: "The app")]
        func real(_ p: String) -> String { URL(fileURLWithPath: p).standardizedFileURL.resolvingSymlinksInPath().path }

        for h in helpers {
            let daemon = h.plist.contains("/LaunchDaemons/")
            let program = real(h.program), inside = program.hasPrefix(real(appPath) + "/")
            // A job the app's developer didn't sign may be another's that only claims its name, as any app can: unticked.
            let theirs = inside || (team != nil && h.team == team)
            let sure = !claimed && (!h.root || theirs)
            out.append(Item(path: h.plist, why: (daemon ? "Starts its administrator helper" : "Starts it in the background")
                                + (sure ? "" : ", not signed by its developer"), sure: sure,
                            job: (daemon ? "system/" : "gui/\(getuid())/") + h.label))
            // Only programs in helper folders: a job may run /usr/bin/open or another app, which aren't this app's to take.
            // A job in your own Library, which anything of yours could have written, names only programs in your Library.
            let helperFolders = (h.plist.hasPrefix(home + "/") ? [home + "/Library/"]
                                 : [system + "/PrivilegedHelperTools/", system + "/Application Support/", home + "/Library/"]).map { real($0) + "/" }
            if helperFolders.contains(where: program.hasPrefix), fm.fileExists(atPath: program) {
                out.append(Item(path: program, why: h.root ? "Its administrator helper, which runs as root" : "Its helper program", sure: sure))
            }
        }

        if id.contains("."), !id.hasPrefix("com.apple.") {
            let mine = ["Application Support", "Caches", "Containers", "Application Scripts", "HTTPStorages", "WebKit", "Preferences",
                        "Preferences/ByHost", "Saved Application State", "Cookies", "Logs"].map { home + "/Library/" + $0 }
            let shared = ["Application Support", "Caches", "Preferences", "Logs"].map { system + "/" + $0 }
            for dir in mine + shared {
                for e in ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted() where e == id || e.hasPrefix(id + ".") {
                    // "com.x.app.pro" may be another app's: only its own files and helpers' names count as sure.
                    let rest = e.dropFirst(id.count)
                    let sure = !claimed && (["", ".plist", ".savedState", ".binarycookies"].contains(rest) || dir.hasSuffix("/ByHost")
                        || helpers.contains { e.hasPrefix($0.label) })
                    out.append(Item(path: dir + "/" + e, why: kind(dir, system: system) + (sure ? "" : ", named like its ID"), sure: sure))
                }
            }
        }
        for g in groups where !g.isEmpty && !g.contains("/") && g != "." && g != ".." && fm.fileExists(atPath: home + "/Library/Group Containers/" + g) {
            out.append(Item(path: home + "/Library/Group Containers/" + g, why: "Space it may share with its developer's other apps", sure: false))
        }
        if !name.isEmpty, !name.contains("/"), name != ".", name != ".." {
            for dir in ["Application Support", "Caches", "Logs"].map({ home + "/Library/" + $0 }) + [system + "/Application Support"]
            where fm.fileExists(atPath: dir + "/" + name) {
                out.append(Item(path: dir + "/" + name, why: kind(dir, system: system) + ", found by its name only", sure: false))
            }
        }

        var seen = Set<String>()
        return out.filter { ($0.path == appPath || !$0.path.hasPrefix(appPath + "/")) && seen.insert($0.path).inserted }
            .map { var i = $0; i.size = size(of: i.path); return i }
    }

    nonisolated static func kind(_ dir: String, system: String) -> String {
        let words = switch (dir as NSString).lastPathComponent {
        case "Caches": "Its cache"
        case "Containers": "Its sandbox"
        case "Application Scripts": "Its scripts folder"
        case "HTTPStorages", "WebKit", "Cookies": "Its web data"
        case "Preferences", "ByHost": "Its settings"
        case "Saved Application State": "Its saved windows"
        case "Logs": "Its logs"
        default: "Its data"
        }
        return dir.hasPrefix(system + "/") ? words + " for every account" : words
    }

    nonisolated static func size(of path: String) -> Int64 {
        let url = URL(fileURLWithPath: path), key = URLResourceKey.totalFileAllocatedSizeKey
        var total = Int64((try? url.resourceValues(forKeys: [key]))?.totalFileAllocatedSize ?? 0)
        if let files = FileManager.default.enumerator(at: url, includingPropertiesForKeys: [key]) {
            for case let f as URL in files { total += Int64((try? f.resourceValues(forKeys: [key]))?.totalFileAllocatedSize ?? 0) }
        }
        return total
    }

    /// Asks the app to quit, as the Dock's Quit does, and waits up to 5 s. Never force-quits: unsaved work is the user's call.
    @MainActor static func quit(_ app: URL) async -> Bool {
        let target = app.standardizedFileURL
        let running = NSWorkspace.shared.runningApplications.filter { $0.bundleURL?.standardizedFileURL == target }
        running.forEach { $0.terminate() }
        for _ in 0..<50 where running.contains(where: { !$0.isTerminated }) { try? await Task.sleep(for: .milliseconds(100)) }
        return running.allSatisfy(\.isTerminated)
    }

    /// Moves the items to the Trash, stopping their launchd jobs first. What sits in folders you can't change (and every
    /// system job) moves in one go as root, behind macOS's own password dialog.
    static func remove(_ items: [Item]) async -> (moved: Int, failed: [String], cancelled: Bool) {
        let fm = FileManager.default
        for job in items.compactMap(\.job) where job.hasPrefix("gui/") { _ = await shAsync("/bin/launchctl", ["bootout", job]) }
        let rest = items.filter { i in
            i.job?.hasPrefix("system/") == true || (try? fm.trashItem(at: URL(fileURLWithPath: i.path), resultingItemURL: nil)) == nil
        }.filter { i in
            // Never root in your own folder: anything of yours could swap a folder on the way for a link to a system file.
            !i.path.hasPrefix(Paths.home.path + "/")
        }
        var cancelled = false
        if !rest.isEmpty {
            let holding = "/Library/Caches/deadfall-trash-" + UUID().uuidString
            cancelled = await runAsAdmin(rootScript(rest, holding: holding, user: NSUserName())).err.contains("-128")
            // As you, from root's holding folder into your Trash. Then only the folders left empty go: anything the Trash
            // didn't take stays where it is, never deleted.
            for slot in (try? fm.contentsOfDirectory(atPath: holding)) ?? [] {
                let dir = holding + "/" + slot
                for name in (try? fm.contentsOfDirectory(atPath: dir)) ?? [] {
                    _ = try? fm.trashItem(at: URL(fileURLWithPath: dir + "/" + name), resultingItemURL: nil)
                }
                rmdir(dir)
            }
            rmdir(holding)
        }
        let failed = items.filter { fm.fileExists(atPath: $0.path) }.map { ($0.path as NSString).lastPathComponent }
        return (items.count - failed.count, failed, cancelled)
    }

    /// Root never resolves a path in your home, where anything of yours could swap the Trash for a link into a system
    /// folder. It moves the items into a new folder only it can open, a numbered slot each so no name can clash, then
    /// hands that folder to you. If the folder's name is taken, it moves nothing.
    nonisolated static func rootScript(_ rest: [Item], holding: String, user: String) -> [String] {
        let h = shellQuote(holding)
        let moves = rest.enumerated().map { k, i in
            let slot = shellQuote(holding + "/\(k)")
            return "{ /bin/mkdir \(slot) && /bin/mv \(shellQuote(i.path)) \(slot)/; } || true"
        }
        return rest.compactMap(\.job).filter { $0.hasPrefix("system/") }.map { "/bin/launchctl bootout \(shellQuote($0)) 2>/dev/null || true" }
            + ["if /bin/mkdir -m 700 \(h); then " + moves.joined(separator: "; ") + "; /usr/sbin/chown -R \(shellQuote(user)) \(h); fi"]
    }
}
