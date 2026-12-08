import Foundation
import Observation
import AppKit

// MARK: - Hardening

struct Check: Identifiable {
    enum Fix { case admin([String]), settings(String), none(String) }

    let id: String
    let title: String
    let why: String
    var passing: Bool
    var state: String
    let fix: Fix
}

// MARK: - Startup items

struct StartupItem: Identifiable {
    var id: String { plist }
    let label: String
    let plist: String
    let program: String
    let scope: String           // "You", "All users", "System"
    let signature: Signature
    let concerns: [String]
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

@Observable @MainActor
final class Audits {
    var checks: [Check] = []
    var startup: [StartupItem] = []
    var extensions: [SystemExtension] = []
    var listeners: [Listener] = []
    var loading = false
    var fixMessage: String?

    var score: (passing: Int, total: Int) { (checks.filter(\.passing).count, checks.count) }

    func refreshAll() async {
        loading = true
        async let c = Task.detached { Self.runChecks() }.value
        async let s = Task.detached { Self.listStartupItems() }.value
        async let e = Task.detached { Self.listExtensions() }.value
        async let l = Task.detached { Self.listListeners() }.value
        (checks, startup, extensions, listeners) = await (c, s, e, l)
        loading = false
    }

    /// Stops a startup item in your own LaunchAgents and moves its plist to quarantine, where it can be restored.
    func remove(_ item: StartupItem, into quarantine: Quarantine) async {
        let unload = Process()
        unload.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        unload.arguments = ["bootout", "gui/\(getuid())", item.plist]
        try? unload.run(); unload.waitUntilExit()
        do {
            try quarantine.add(Finding(path: item.plist, name: "Startup item \(item.label)", engine: "Startup items", severity: .low))
            fixMessage = "\(item.label) is stopped and its plist is in Quarantine. Restore it there to undo."
        } catch { fixMessage = error.localizedDescription }
        startup = await Task.detached { Self.listStartupItems() }.value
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
        ]
    }

    nonisolated static func listStartupItems() -> [StartupItem] {
        let dirs = [(Paths.home.appending(path: "Library/LaunchAgents").path, "You"),
                    ("/Library/LaunchAgents", "All users"), ("/Library/LaunchDaemons", "System")]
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
                let sig: Signature = FileManager.default.fileExists(atPath: program) ? signature(of: URL(fileURLWithPath: program)) : .unsigned
                if !FileManager.default.fileExists(atPath: program) { concerns.append("Program is missing") }
                if ["/tmp/", "/private/tmp/", "/Users/Shared/"].contains(where: program.hasPrefix) { concerns.append("Runs from a shared folder") }
                if program.contains("/.") { concerns.append("Program is hidden") }
                if !sig.trusted && FileManager.default.fileExists(atPath: program) { concerns.append(sig.label) }
                out.append(StartupItem(label: p["Label"] as? String ?? file, plist: path, program: program,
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
        }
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
                var buf = [CChar](repeating: 0, count: 4096)
                let path = proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : ""
                result.append(Listener(process: cmd, pid: pid, path: path, address: addr))
            default: break
            }
        }
        return result.sorted { ($0.exposed ? 0 : 1, $0.process) < ($1.exposed ? 0 : 1, $1.process) }
    }
}
