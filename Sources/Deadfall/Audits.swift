import Foundation
import Observation
import AppKit
import CryptoKit

// MARK: - Hardening

struct Check: Identifiable {
    enum Fix { case admin([String]), settings(String), none(String) }

    let id: String
    let title: String
    let why: String
    var passing: Bool
    var state: String
    let fix: Fix
    /// Time Machine's latest backup, when its disk is connected and it can be verified now.
    var verify: String? = nil
}

// MARK: - Startup items

struct StartupItem: Identifiable {
    var id: String { plist }
    let label: String
    let plist: String
    let program: String
    let scope: String           // "You", "All users", "System"
    let signature: Signature?   // nil for what isn't code: shell files, cron lines, policies
    let concerns: [String]
    var kind = Footholds.Kind.launchd
}

struct SystemExtension: Identifiable {
    var id: String { bundleID }
    let name: String
    let bundleID: String
    let team: String
    let enabled: Bool
}

// MARK: - Network

struct Listener: Identifiable {
    var id: String { "\(pid)-\(address)" }
    let process: String
    let pid: Int32
    let path: String
    let address: String
    var exposed: Bool {
        address.hasPrefix("*:") || address.hasPrefix("0.0.0.0:") || address.hasPrefix("[::]:")
            || !(address.hasPrefix("127.") || address.hasPrefix("[::1]") || address.hasPrefix("localhost"))
    }
    var port: String { address.split(separator: ":").last.map(String.init) ?? "" }
}

/// A connection a program has open to another computer: TCP, or UDP aimed at one address (QUIC, as browsers use).
struct Connection: Identifiable {
    var id: String { "\(pid)-\(proto)-\(local)-\(remote)" }
    let process: String
    let pid: Int32
    let proto, local, remote: String
    var path = ""
    var port: String { remote.split(separator: ":").last.map(String.init) ?? "" }
    /// Who the history files it under: the program's path, or its name when the path can't be read.
    var owner: String { path.isEmpty ? process : path }
}

@Observable @MainActor
final class Audits {
    var checks: [Check] = []
    var startup: [StartupItem] = []
    var extensions: [SystemExtension] = []
    var browserExtensions: [BrowserExtension] = []
    var blockedBrowsers: [String] = []
    var listeners: [Listener] = []
    var connections: [Connection] = []
    var history: [Store.NetSignal] = []
    var signals = 0                         // everything in the history, not just the rows shown
    var loading = false
    private var seenNet = Set<String>()     // what the last check saw, so a connection still open isn't counted again
    private var netTimer: Timer?
    var fixMessage: String?
    var startupNote: String?                // startup places that need the helper to read
    var grants: [Footholds.Grant] = []
    var grantsBlocked = false               // a permission database needs Full Disk Access
    var wallets: [Footholds.WalletCheck] = []
    var walletsChecked: Date?               // when the wallet apps were last checked, file by file
    var checkingWallets = false
    private var warnedWallets = Set<String>()
    /// When the latest backup's check started, while it runs, and what it found.
    var verifying: Date?
    var verified: String?

    var score: (passing: Int, total: Int) { (checks.filter(\.passing).count, checks.count) }

    func refreshAll() async {
        loading = true
        async let c = Task.detached { Self.runChecks() }.value
        async let s = Task.detached { Self.listStartupItems() }.value
        async let f = Task.detached { Footholds.startup() }.value
        async let g = Task.detached { Footholds.grants() }.value
        async let w: Void = checkWallets()
        async let e = Task.detached { Self.listExtensions() }.value
        async let l = Task.detached { Self.listListeners() }.value
        async let b = Task.detached { Self.listBrowserExtensions() }.value
        (checks, startup, extensions, listeners, browserExtensions) = await (c, s, e, l, b)
        let more = await f
        (startup, startupNote) = (startup + more.items, more.note)
        (grants, grantsBlocked) = await g
        await w
        blockedBrowsers = await Task.detached { Self.blockedBrowsers() }.value
        loading = false
    }

    /// Checks every wallet app again, file by file. Also run when the helper says one was changed, so the Overview isn't stale.
    func checkWallets() async {
        checkingWallets = true
        wallets = await Task.detached { Footholds.checkWallets() }.value
        (walletsChecked, checkingWallets) = (.now, false)
        for x in wallets where x.level == .bad && warnedWallets.insert(x.path).inserted { notify(x.headline, x.detail, critical: true) }
    }

    /// Checks open ports and live connections every 15 seconds and adds anything new to the history.
    // Limit: polls lsof, so a connection that opens and closes between checks is missed. A Network Extension filter sees every one, but needs Apple's entitlement.
    func watchNetwork() {
        netTimer?.invalidate()
        netTimer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in Task { @MainActor in await self?.pollNetwork() } }
        Task { await pollNetwork() }
    }

    func pollNetwork() async {
        let before = seenNet
        let (l, c, keys, history, signals) = await Task.detached {
            let l = Self.listListeners(), c = Self.listConnections()
            let rows = l.map { Store.NetRow(key: "listen|\($0.path.isEmpty ? $0.process : $0.path)|\($0.address)", process: $0.process, path: $0.path, what: $0.address, listening: true) }
                + c.map { Store.NetRow(key: "out|\($0.owner)|\($0.proto)|\($0.remote)", process: $0.process, path: $0.path, what: $0.remote, listening: false) }
            Store.shared.recordNet(rows, new: { !before.contains($0) }, at: Date())
            return (l, c, Set(rows.map(\.key)), Store.shared.netHistory(limit: 300), Store.shared.netCount())
        }.value
        (listeners, connections, seenNet, self.history, self.signals) = (l, c, keys, history, signals)
    }

    func clearHistory() {
        Store.shared.clearNet()
        (seenNet, history, signals) = ([], [], 0)
    }

    /// Stops a startup item in your own LaunchAgents and moves its plist to quarantine, where it can be restored.
    func remove(_ item: StartupItem, into quarantine: Quarantine) async {
        _ = await shAsync("/bin/launchctl", ["bootout", "gui/\(getuid())", item.plist])      // off the main thread: a stuck job can take seconds
        do {
            try quarantine.add(Finding(path: item.plist, name: "Startup item \(item.label)", engine: "Startup items", severity: .low))
            fixMessage = "\(item.label) is stopped and its plist is in Quarantine. Restore it there to undo."
            if !item.concerns.isEmpty { Telemetry.shared.caught("startup-removed") }
        } catch { fixMessage = error.localizedDescription }
        startup = await Task.detached { Self.allStartupItems() }.value
    }

    func apply(_ check: Check) async {
        switch check.fix {
        case .admin(let lines):
            let r = await runAsAdmin(lines)
            fixMessage = r.ok ? "\(check.title): fixed." : (r.err.contains("-128") ? nil : r.err)
        case .settings(let url):
            NSWorkspace.shared.open(URL(string: url)!)
        case .none: break
        }
        checks = await Task.detached { Self.runChecks() }.value
    }

    nonisolated static func runChecks() -> [Check] {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let csr = sh("/usr/bin/csrutil", ["status"]).out
        let fv = sh("/usr/bin/fdesetup", ["status"]).out
        let gk = sh("/usr/sbin/spctl", ["--status"]).out
        let fwState = sh(fw, ["--getglobalstate"]).out
        let stealth = sh(fw, ["--getstealthmode"]).out
        let signed = sh(fw, ["--getallowsignedapp"]).out
        let guest = sh("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"]).out
        let lock = sh("/usr/sbin/sysadminctl", ["-screenLock", "status"]).err
        let su = "/Library/Preferences/com.apple.SoftwareUpdate"
        let critical = sh("/usr/bin/defaults", ["read", su, "CriticalUpdateInstall"]).out.hasPrefix("1")
        let config = sh("/usr/bin/defaults", ["read", su, "ConfigDataInstall"]).out.hasPrefix("1")
        let ssh = sh("/bin/launchctl", ["print", "system/com.openssh.sshd"]).ok
        let screen = sh("/bin/launchctl", ["print", "system/com.apple.screensharing"]).ok
        let xpDate = (try? FileManager.default.attributesOfItem(atPath: Paths.xprotect)[.modificationDate] as? Date) ?? .distantPast
        let xpVersion = NSDictionary(contentsOfFile: Paths.xprotect + "/Contents/Info.plist")?["CFBundleShortVersionString"] as? String ?? "?"
        let security = "x-apple.systempreferences:com.apple.preference.security"
        let sharing = "x-apple.systempreferences:com.apple.Sharing-Settings.extension"

        return [
            Check(id: "sip", title: "System Integrity Protection", why: "Stops anything, even root, from modifying macOS itself.",
                  passing: csr.contains("enabled"), state: csr.contains("enabled") ? "On" : "Off",
                  fix: .none("Turn it back on from Recovery with csrutil enable.")),
            Check(id: "filevault", title: "FileVault disk encryption", why: "Keeps your data unreadable if the Mac is lost or stolen.",
                  passing: fv.contains("On"), state: fv.contains("On") ? "On" : "Off", fix: .settings(security + "?FileVault")),
            Check(id: "gatekeeper", title: "Gatekeeper", why: "Blocks apps that aren't from a known developer or notarized by Apple.",
                  passing: gk.contains("enabled"), state: gk.contains("enabled") ? "On" : "Off",
                  fix: .admin(["spctl --global-enable"])),
            Check(id: "firewall", title: "Firewall", why: "Blocks unwanted incoming connections.",
                  passing: fwState.contains("enabled"), state: fwState.contains("enabled") ? "On" : "Off",
                  fix: .admin(["\(fw) --setglobalstate on"])),
            Check(id: "stealth", title: "Stealth mode", why: "Your Mac doesn't answer probes from the network, so scanners can't find it.",
                  passing: stealth.contains("on"), state: stealth.contains("on") ? "On" : "Off",
                  fix: .admin(["\(fw) --setstealthmode on"])),
            Check(id: "signed", title: "Ask before downloaded apps accept connections",
                  why: "Otherwise any signed app you download can open a port to your network without asking.",
                  passing: signed.contains("DISABLED"), state: signed.contains("DISABLED") ? "Asks" : "Allowed automatically",
                  fix: .admin(["\(fw) --setallowsignedapp off"])),
            Check(id: "guest", title: "Guest account off", why: "A guest login gives anyone at the keyboard a session on your Mac.",
                  passing: !guest.hasPrefix("1"), state: guest.hasPrefix("1") ? "On" : "Off",
                  fix: .admin(["sysadminctl -guestAccount off"])),
            Check(id: "lock", title: "Password required right after sleep", why: "Closes the window where an unattended Mac is still unlocked.",
                  passing: lock.contains("immediate"), state: lock.contains("immediate") ? "Immediately" : "After a delay",
                  fix: .settings("x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension")),
            Check(id: "responses", title: "Automatic security responses", why: "Lets Apple push XProtect and urgent fixes without waiting for you.",
                  passing: critical && config, state: critical && config ? "On" : "Off",
                  fix: .admin(["defaults write \(su) CriticalUpdateInstall -bool true", "defaults write \(su) ConfigDataInstall -bool true"])),
            Check(id: "ssh", title: "Remote Login (SSH) off", why: "An SSH server is a door into your Mac. Leave it closed unless you use it.",
                  passing: !ssh, state: ssh ? "On" : "Off", fix: .settings(sharing)),
            Check(id: "screen", title: "Screen Sharing off", why: "Remote control of this screen is a favorite of tech-support scammers.",
                  passing: !screen, state: screen ? "On" : "Off", fix: .settings(sharing)),
            Check(id: "xprotect", title: "XProtect definitions are fresh", why: "Apple's built-in malware definitions update quietly in the background.",
                  passing: xpDate > Date().addingTimeInterval(-30 * 86400), state: "Version \(xpVersion), \(xpDate.relative)",
                  fix: .settings("x-apple.systempreferences:com.apple.Software-Update-Settings.extension")),
            timeMachine(),
        ]
    }

    // MARK: Time Machine

    nonisolated static func timeMachine() -> Check {
        let info = Data(sh("/usr/bin/tmutil", ["destinationinfo", "-X"]).out.utf8)
        // latestbackup mounts backup disks it can reach, so it's asked only while a local one is already connected.
        let here = destinations(info).contains { $0["Kind"] as? String == "Local" && $0["MountPoint"] != nil }
        return timeMachine(destinations: info, latest: here ? sh("/usr/bin/tmutil", ["latestbackup"]).out : "",
                    prefs: NSDictionary(contentsOfFile: "/Library/Preferences/com.apple.TimeMachine.plist") as? [String: Any],
                    snapshots: sh("/usr/bin/tmutil", ["listlocalsnapshots", "/"]).out)
    }

    /// Set up, how old the last backup is, whether its disk is here, and local snapshots, with what to do about it.
    /// `latest` is what tmutil latestbackup printed, which needs Full Disk Access; Time Machine's settings file keeps the dates too.
    nonisolated static func destinations(_ info: Data) -> [[String: Any]] {
        ((try? PropertyListSerialization.propertyList(from: info, format: nil)) as? [String: Any])?["Destinations"] as? [[String: Any]] ?? []
    }

    nonisolated static func timeMachine(destinations info: Data, latest: String, prefs: [String: Any]?, snapshots: String, now: Date = Date()) -> Check {
        let dests = destinations(info)
        let name = dests.compactMap { $0["Name"] as? String }.first.map { "“\($0)”" } ?? "your backup disk"
        let connected = dests.contains { $0["MountPoint"] != nil }
        let stamp = DateFormatter()
        stamp.locale = Locale(identifier: "en_US_POSIX")
        stamp.dateFormat = "yyyy-MM-dd-HHmmss"
        let path = latest.trimmingCharacters(in: .whitespacesAndNewlines)
        let named = path.hasPrefix("/") ? path.range(of: #"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}(?=[^/]*$)"#, options: .regularExpression).flatMap { stamp.date(from: String(path[$0])) } : nil
        let recorded = (prefs?["Destinations"] as? [[String: Any]] ?? []).flatMap { $0["SnapshotDates"] as? [Date] ?? [] }.max()
        let last = [named, recorded].compactMap { $0 }.max()
        let local = snapshots.split(separator: "\n").filter { $0.contains("com.apple.TimeMachine.") }.count
        let snaps = local == 0 ? "no local snapshots on this Mac" : local == 1 ? "one local snapshot on this Mac" : "\(local) local snapshots on this Mac"
        let (passing, state): (Bool, String)
        if dests.isEmpty {
            (passing, state) = (false, "Not set up. Plug in a disk you keep only for backups and turn on Time Machine in System Settings")
        } else if let last, now.timeIntervalSince(last) > 7 * 86_400 {
            (passing, state) = (false, "Last backup \(last.relative), \(snaps). Connect \(name) and let Time Machine catch up")
        } else if let last {
            (passing, state) = (true, "Last backup \(last.relative) to \(name), " + (connected ? "connected now" : "not connected now") + ", \(snaps)")
        } else {
            (passing, state) = (true, "Backing up to \(name), " + (connected ? "connected now" : "not connected now") + ", \(snaps)"
                                + ". Deadfall can't see when the last backup ran until you give it Full Disk Access")
        }
        return Check(id: "timemachine", title: "Time Machine backups",
                     why: "Ransomware deletes backups first. A recent backup on a disk you can unplug is how you get your files back.",
                     passing: passing, state: state, fix: .settings("x-apple.systempreferences:com.apple.Time-Machine-Settings.extension"),
                     verify: connected && named != nil && FileManager.default.fileExists(atPath: path) ? path : nil)
    }

    /// Checks every file in the latest backup against the checksum Time Machine recorded. Takes a while; it runs in the background.
    func verify(_ backup: String) {
        guard verifying == nil else { return }
        (verifying, verified) = (Date(), nil)
        Task {
            let r = await shAsync("/usr/bin/tmutil", ["verifychecksums", backup])
            (verified, verifying) = (Self.verdict(r), nil)
            notify("Backup check finished", verified ?? "")
        }
    }

    /// tmutil prints nothing for a file that matches, "!" before one that doesn't and "?" before one whose checksum is unreadable.
    nonisolated static func verdict(_ r: ShellResult) -> String {
        let bad = r.out.split(separator: "\n").filter { $0.hasPrefix("!") || $0.hasPrefix("?") }
        if let first = bad.first {
            return (bad.count == 1 ? "One file" : "\(bad.count) files") + " in the latest backup don't match what was backed up, such as \(first.dropFirst().trimmingCharacters(in: .whitespaces)). "
                + "Let Time Machine make a fresh backup. If this keeps happening, the backup disk may be failing."
        }
        if r.ok { return "Every file in the latest backup matches what was backed up." }
        let err = r.err.trimmingCharacters(in: .whitespacesAndNewlines)
        if err.lowercased().contains("permitted") || err.lowercased().contains("full disk") || err.lowercased().contains("privilege") {
            return "macOS didn't let Deadfall read the backup. Give Deadfall Full Disk Access in System Settings, Privacy & Security, then try again."
        }
        return "The check stopped" + (err.isEmpty ? "." : ": \(err).") + " Make sure the backup disk is still connected, then try again."
    }

    nonisolated static func listStartupItems(dirs: [(String, String)] = [(Paths.home.appending(path: "Library/LaunchAgents").path, "You"),
                                                                         ("/Library/LaunchAgents", "All users"), ("/Library/LaunchDaemons", "System")]) -> [StartupItem] {
        let interpreters: Set<String> = ["bash", "sh", "zsh", "python", "python3", "perl", "ruby", "osascript", "node"]
        var out: [StartupItem] = []
        for (dir, scope) in dirs {
            for file in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] where file.hasSuffix(".plist") {
                let path = dir + "/" + file
                guard let p = NSDictionary(contentsOfFile: path) as? [String: Any] else { continue }
                let args = p["ProgramArguments"] as? [String] ?? []
                var program = p["Program"] as? String ?? args.first ?? ""
                var concerns: [String] = []
                let name = (program as NSString).lastPathComponent
                if program == "open" || program == "/usr/bin/open" { program = args.dropFirst().first { !$0.hasPrefix("-") } ?? program }
                if interpreters.contains(name), let script = args.dropFirst().first(where: { $0.hasPrefix("/") }) {
                    concerns.append("Runs a \(name) script")
                    program = script
                }
                guard !program.isEmpty || p["Label"] != nil else { continue }       // launchd can't load it: an empty leftover
                let (sig, found) = Footholds.programConcerns(program)
                // With its program gone it can't run: a leftover, as with a login item whose app was deleted.
                let gone = found == ["Program is missing"]
                concerns += gone ? [] : found
                out.append(StartupItem(label: (p["Label"] as? String ?? file) + (gone ? " (left over, its program is gone)" : ""), plist: path, program: program,
                                       scope: scope, signature: sig, concerns: concerns))
            }
        }
        return out.sorted { ($0.concerns.count, $1.label) > ($1.concerns.count, $0.label) }
    }

    nonisolated static func listExtensions() -> [SystemExtension] {
        sh("/usr/bin/systemextensionsctl", ["list"]).out.split(separator: "\n").compactMap { line in
            let cols = line.split(separator: "\t", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
            guard cols.count >= 6, cols[2].count == 10 else { return nil }
            let bundle = cols[3].components(separatedBy: " (").first ?? cols[3]
            return SystemExtension(name: cols[4], bundleID: bundle, team: cols[2], enabled: cols[0] == "*")
        } + listKexts()
    }

    /// Kernel extensions, as Objective-See's KextViewr lists them: third-party ones installed, and whether macOS loaded them.
    nonisolated static func listKexts() -> [SystemExtension] {
        let loaded = Set(sh("/usr/bin/kmutil", ["showloaded", "--list-only"]).out.split(separator: "\n").compactMap { line in
            line.split(separator: " ").first { $0.contains(".") && !$0.hasPrefix("0x") }.map(String.init)
        })
        var out = ((try? FileManager.default.contentsOfDirectory(at: URL(fileURLWithPath: "/Library/Extensions"), includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "kext" }.map { url in
                let id = Bundle(url: url)?.bundleIdentifier ?? url.lastPathComponent
                return SystemExtension(name: url.deletingPathExtension().lastPathComponent + ", kernel extension", bundleID: id,
                                       team: Analysis.inspect(url).team ?? "none", enabled: loaded.contains(id))
            }
        for id in loaded.sorted() where !id.hasPrefix("com.apple.") && !out.contains(where: { $0.bundleID == id }) {
            out.append(SystemExtension(name: id + ", kernel extension", bundleID: id, team: "unknown", enabled: true))
        }
        return out
    }

    nonisolated static func listListeners() -> [Listener] {
        let out = sh("/usr/sbin/lsof", ["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"]).out
        var pid: Int32 = 0, cmd = ""
        var seen = Set<String>()
        var result: [Listener] = []
        for line in out.split(separator: "\n") {
            switch line.first {
            case "p": pid = Int32(line.dropFirst()) ?? 0
            case "c": cmd = String(line.dropFirst())
            case "n":
                let addr = String(line.dropFirst())
                guard seen.insert("\(pid)\(addr)").inserted else { continue }
                result.append(Listener(process: cmd, pid: pid, path: exe(pid), address: addr))
            default: break
            }
        }
        return result.sorted { ($0.exposed ? 0 : 1, $0.process) < ($1.exposed ? 0 : 1, $1.process) }
    }

    nonisolated static func exe(_ pid: Int32) -> String {
        var buf = [CChar](repeating: 0, count: 4096)
        return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : ""
    }

    /// Programs running as you that are connected to another computer right now. Without administrator rights
    /// lsof can't see macOS's own services, and connections inside this Mac are left out.
    nonisolated static func listConnections() -> [Connection] {
        var paths: [Int32: String] = [:]
        return connections(sh("/usr/sbin/lsof", ["-nP", "-i", "-F", "pcPnT"]).out).map { c in
            var c = c
            c.path = paths[c.pid] ?? exe(c.pid)
            paths[c.pid] = c.path
            return c
        }
    }

    /// Reads `lsof -F pcPnT`: TCP connections that are established, and UDP sockets aimed at one address.
    nonisolated static func connections(_ out: String) -> [Connection] {
        var pid: Int32 = 0, cmd = "", proto = "", name = "", state = ""
        var result: [Connection] = [], seen = Set<String>()
        func flush() {
            defer { (proto, name, state) = ("", "", "") }
            guard let arrow = name.range(of: "->"), proto == "UDP" || state == "ESTABLISHED" else { return }
            let local = String(name[..<arrow.lowerBound]), remote = String(name[arrow.upperBound...])
            guard !["127.", "[::1]", "localhost"].contains(where: remote.hasPrefix), seen.insert("\(pid)\(proto)\(name)").inserted else { return }
            result.append(Connection(process: cmd, pid: pid, proto: proto, local: local, remote: remote))
        }
        for line in out.split(separator: "\n") {
            let v = String(line.dropFirst())
            switch line.first {
            case "p": flush(); pid = Int32(v) ?? 0
            case "c": cmd = v
            case "f": flush()
            case "P": proto = v
            case "n": name = v
            case "T": if v.hasPrefix("ST=") { state = String(v.dropFirst(3)) }
            default: break
            }
        }
        flush()
        return result.sorted { ($0.process.lowercased(), $0.remote) < ($1.process.lowercased(), $1.remote) }
    }
}

// MARK: - Browser extensions

struct BrowserExtension: Identifiable {
    var id: String { folder + extID }
    let browser: String
    let extID: String
    let name: String
    let folder: String          // its files, or the file telling the browser to install it
    let enabled: Bool
    let origin: [String]        // how it got here, when that's not a browser's store
    let powers: [String]        // what it can do
    var profile = ""
    var declaredPermissions = Set<String>()
    var publisher = ""
    var updateURL = ""

    var reviewID: String { [browser, profile.isEmpty ? folder : profile, extID].joined(separator: "\n") }
    var reviewState: ExtensionState {
        func digest(_ text: String) -> String { hex(SHA256.hash(data: Data(text.utf8))) }
        return ExtensionState(permissions: Set(declaredPermissions.map(digest)), author: digest(publisher),
                              updateSource: digest(updateURL), enabled: enabled)
    }
}

extension Audits {
    /// Chrome-family browsers' data folders under Application Support.
    // Limit: Chrome family only. Safari extensions come only through the App Store; add Firefox when someone uses it.
    nonisolated static let chromium = [("Chrome", "Google/Chrome"), ("Brave", "BraveSoftware/Brave-Browser"), ("Edge", "Microsoft Edge"),
                                       ("Vivaldi", "Vivaldi"), ("Opera", "com.operasoftware.Opera"), ("Arc", "Arc/User Data"), ("Chromium", "Chromium")]
    nonisolated static let stores: Set<String> = ["clients2.google.com", "edge.microsoft.com", "extension-updates.opera.com"]

    nonisolated static func listBrowserExtensions(in roots: [URL] = [Paths.home.appending(path: "Library/Application Support"),
                                                                    URL(filePath: "/Library/Application Support")]) -> [BrowserExtension] {
        let fm = FileManager.default
        func json(_ url: URL) -> [String: Any] { (try? JSONSerialization.jsonObject(with: Data(contentsOf: url))) as? [String: Any] ?? [:] }
        var out: [BrowserExtension] = []
        for root in roots {
            for (browser, rel) in chromium {
                let dir = root.appending(path: rel)
                // The channel adware uses: a file that makes the browser install an extension on its next start.
                let sideloads = dir.appending(path: "External Extensions")
                for f in (try? fm.contentsOfDirectory(atPath: sideloads.path)) ?? [] where f.hasSuffix(".json") {
                    let j = json(sideloads.appending(path: f))
                    let from = (j["external_crx"] as? String) ?? (j["external_update_url"] as? String).flatMap { URL(string: $0)?.host() } ?? "somewhere"
                    out.append(BrowserExtension(browser: browser, extID: String(f.dropLast(5)), name: "Waiting to install from \(from)",
                                                folder: sideloads.appending(path: f).path, enabled: true,
                                                origin: ["Another program set it to install itself"], powers: []))
                }
                let profiles = [dir] + ((try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
                for profile in profiles where fm.fileExists(atPath: profile.appending(path: "Preferences").path)
                                              && !["System Profile", "Guest Profile"].contains(profile.lastPathComponent) {
                    var settings: [String: Any] = [:]
                    for file in ["Preferences", "Secure Preferences"] {
                        let s = (json(profile.appending(path: file))["extensions"] as? [String: Any])?["settings"] as? [String: Any] ?? [:]
                        settings.merge(s) { $1 }
                    }
                    for (id, value) in settings {
                        guard let s = value as? [String: Any] else { continue }
                        let location = s["location"] as? Int ?? 1
                        guard ![5, 10].contains(location), s["was_installed_by_default"] as? Bool != true, s["was_installed_by_oem"] as? Bool != true
                        else { continue }                                       // parts of the browser itself
                        let path = s["path"] as? String ?? ""
                        let folder = location == 4 ? URL(filePath: path) : profile.appending(path: "Extensions").appending(path: path)
                        let manifest = s["manifest"] as? [String: Any] ?? json(folder.appending(path: "manifest.json"))
                        guard !manifest.isEmpty, manifest["theme"] == nil else { continue }
                        out.append(BrowserExtension(browser: browser, extID: id, name: localized(manifest, folder), folder: folder.path,
                                                    enabled: s["state"] as? Int != 0 && (s["disable_reasons"] as? Int ?? 0) == 0
                                                        && (s["disable_reasons"] as? [Any] ?? []).isEmpty,
                                                    origin: origin(location, manifest), powers: powers(manifest),
                                                    profile: profile.path,
                                                    declaredPermissions: Set(["permissions", "host_permissions", "optional_permissions", "optional_host_permissions"]
                                                        .flatMap { manifest[$0] as? [String] ?? [] }),
                                                    publisher: manifest["author"] as? String ?? "",
                                                    updateURL: manifest["update_url"] as? String ?? ""))
                    }
                }
            }
        }
        return out.sorted { ($0.origin.isEmpty ? 1 : 0, -$0.powers.count, $0.name) < ($1.origin.isEmpty ? 1 : 0, -$1.powers.count, $1.name) }
    }

    /// Browsers whose folder macOS wouldn't let Deadfall look inside, so their extensions went unchecked.
    nonisolated static func blockedBrowsers() -> [String] {
        let support = Paths.home.appending(path: "Library/Application Support")
        return chromium.filter { _, rel in
            let dir = support.appending(path: rel).path
            return FileManager.default.fileExists(atPath: dir) && (try? FileManager.default.contentsOfDirectory(atPath: dir)) == nil
        }.map(\.0)
    }

    nonisolated private static func origin(_ location: Int, _ manifest: [String: Any]) -> [String] {
        switch location {
        case 4: return ["Loaded unpacked, in developer mode"]
        case 8: return ["Loaded by a command-line switch"]
        case 7, 9: return ["Forced on by a browser policy"]
        case 2, 3, 6: return ["Installed by another program"]
        default:
            guard let update = manifest["update_url"] as? String else { return ["Installed from a file, not a store"] }
            let host = URL(string: update)?.host() ?? update
            return stores.contains(host) ? [] : ["Updates from \(host), not a browser's store"]
        }
    }

    nonisolated private static func powers(_ m: [String: Any]) -> [String] {
        let perms = (m["permissions"] as? [Any] ?? []).compactMap { $0 as? String }
        let hosts = perms + (m["host_permissions"] as? [String] ?? [])
            + (m["content_scripts"] as? [[String: Any]] ?? []).flatMap { $0["matches"] as? [String] ?? [] }
        let everySite = hosts.contains { $0 == "<all_urls>" || $0.components(separatedBy: "://").dropFirst().first?.hasPrefix("*/") == true }
        var out: [String] = everySite ? ["Reads and changes every website"] : []
        let named = [("nativeMessaging", "Talks to programs on your Mac"), ("debugger", "Can take full control of tabs"),
                     ("proxy", "Can reroute your traffic"), ("management", "Can turn other extensions off"),
                     ("clipboardRead", "Reads your clipboard"), ("history", "Reads your history")]
        out += named.filter { perms.contains($0.0) }.map(\.1)
        if everySite && perms.contains("cookies") { out.append("Reads your cookies on every site") }
        return out
    }

    /// Names like "__MSG_appName__" are looked up in the extension's default language.
    nonisolated private static func localized(_ m: [String: Any], _ folder: URL) -> String {
        let name = m["name"] as? String ?? "Unnamed"
        guard name.hasPrefix("__MSG_"), name.hasSuffix("__") else { return name }
        let key = name.dropFirst(6).dropLast(2).lowercased()
        let file = folder.appending(path: "_locales/\(m["default_locale"] as? String ?? "en")/messages.json")
        let messages = (try? JSONSerialization.jsonObject(with: Data(contentsOf: file))) as? [String: Any] ?? [:]
        return (messages.first { $0.key.lowercased() == key }?.value as? [String: Any])?["message"] as? String ?? name
    }
}
