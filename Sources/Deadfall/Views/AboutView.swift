import SwiftUI
import AppKit
import SystemConfiguration
import UniformTypeIdentifiers

/// Settings › About: what this is, where its logs are, a report you read before anyone else does, and who it's built on.
struct AboutSettings: View {
    @Environment(AppModel.self) private var model
    @State private var report: Diagnostics.Report?
    @State private var crashes: [URL] = []
    @State private var integrity: [Integrity.Result] = []
    @State private var checking = false
    @State private var uninstalling = false
    @State private var uninstallProblem: String?

    private static let credits: [(name: String, does: String, url: String?)] = [
        ("YARA", "The pattern engine every rule runs in.", "https://virustotal.github.io/yara/"),
        ("YARA Forge", "Community YARA rules, gathered and checked.", "https://yarahq.github.io"),
        ("MalwareBazaar", "abuse.ch's feed of known malware fingerprints.", "https://bazaar.abuse.ch"),
        ("ClamAV", "A second, optional set of signatures.", "https://www.clamav.net"),
        ("XProtect", "Apple's own signatures, already on every Mac.", nil),
        ("Tor", "The cage's private way out to the internet.", "https://www.torproject.org"),
        ("INetSim", "The cage's fake internet follows its lead.", "https://www.inetsim.org"),
        ("Natural Earth", "The coastlines on the threat map.", "https://www.naturalearthdata.com"),
        ("world-atlas", "Natural Earth's shapes, ready for the web.", "https://github.com/topojson/world-atlas"),
        ("Canarytokens", "Thinkst's free canary keys for the decoys.", "https://canarytokens.org"),
        ("VirusTotal", "Optional second opinions on a file.", "https://www.virustotal.com"),
        ("Homebrew", "How YARA and ClamAV get onto your Mac.", "https://brew.sh"),
    ]

    var body: some View {
        Form {
            Section {
                HStack(spacing: 16) {
                    Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 76, height: 76).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Deadfall").font(.display(28)).tracking(-0.6).offRegister(2).accessibilityAddTraits(.isHeader)
                        Text("Version \(Telemetry.version)").textSelection(.enabled)
                        Text("A free, open-source tripwire antivirus for macOS. GPL-3.0.").font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 8)
                    Link(destination: Diagnostics.home) { Label("GitHub", systemImage: "arrow.up.right") }
                        .buttonStyle(.outlined)
                        .help(Diagnostics.home.absoluteString)
                }
                .padding(.vertical, 4)
            }

            Section {
                @Bindable var updates = Updates.shared
                Toggle(isOn: Binding(get: { updates.daily == true }, set: { updates.daily = $0 })) {
                    Text("Check for a new version once a day")
                    Text("Deadfall asks GitHub for its newest release. GitHub sees your Mac's internet address; nothing else is sent, and nothing installs until you press Update.")
                }
                HStack {
                    if updates.busy { ProgressView().controlSize(.small) }
                    if let s = updates.status { Text(s).font(.callout).foregroundStyle(.secondary) }
                    Spacer()
                    Button("What's new") { updates.show(.whatsNew(Array(Changelog.bundled.prefix(3)))) }
                        .buttonStyle(.outlined).disabled(Changelog.bundled.isEmpty)
                    Button("Check now") { Task { await updates.check(quietly: false) } }
                        .buttonStyle(.inked).disabled(updates.busy)
                }
            } header: {
                SectionTitle(text: "Updates")
            }

            Section {
                Text("Checks that this copy of Deadfall is the one that was released and that nothing has changed it since: its signature against every file inside it, who can change those files, and the helper installed as root. Then it compares its code hash with the one published with this version's release on GitHub.")
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(integrity) { r in
                    Label(r.what, systemImage: r.ok ? "checkmark.seal.fill" : "xmark.octagon.fill")
                        .foregroundStyle(r.ok ? Color.primary : Palette.rust)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    if !integrity.isEmpty && !checking {
                        Text(integrity.allSatisfy(\.ok) ? "Untouched." : "Something doesn't match. Reinstall Deadfall from its release.").font(.headline)
                    }
                    Spacer()
                    Button(checking ? "Checking…" : "Check for tampering") {
                        Task {
                            checking = true
                            integrity = await Task.detached { Integrity.local() }.value
                            integrity.append(await Integrity.release())
                            checking = false
                        }
                    }
                    .buttonStyle(.inked).disabled(checking)
                }
            } header: {
                SectionTitle(text: "Is this Deadfall untouched?")
            }

            Section {
                LogRow(title: "Helper's log", detail: "What the root helper did, and any trouble it had.", url: Diagnostics.helperLog)
                LogRow(title: "Catch log", detail: "Every catch, one line each.", url: Paths.incidents)
                LogRow(title: "Deadfall's folder", detail: "Rules, quarantine, file memory and settings.", url: Paths.support)
                LabeledContent {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting(crashes.isEmpty ? [CrashReports.folders[0]] : crashes) }
                        .buttonStyle(.outlined)
                } label: {
                    Text("Crash reports")
                    Text(crashes.isEmpty ? "None waiting." : crashes.count == 1 ? "One waiting." : "\(spelled(crashes.count)) waiting.")
                }
            } header: {
                SectionTitle(text: "Logs")
            }

            Section {
                Text("Deadfall puts together a report and shows you every word of it first. Your names and the Mac's become [REDACTED], email and network addresses [REMOVED FOR PRIVACY], and IDs [CLASSIFIED]. Nothing is sent: you copy it, open GitHub, and post it yourself if you want to.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Make a report…") { report = Diagnostics.Report(text: Diagnostics.report(model)) }.buttonStyle(.inked)
                }
            } header: {
                SectionTitle(text: "Report a problem")
            }

            Section {
                LabeledContent("Made by") {
                    Link("nicholaslegit-sys", destination: URL(string: "https://github.com/nicholaslegit-sys")!)
                }
                ForEach(Self.credits, id: \.name) { c in
                    LabeledContent {
                        if let url = c.url.flatMap(URL.init(string:)) { Link("Website", destination: url).help(url.absoluteString) }
                    } label: {
                        Text(c.name)
                        Text(c.does)
                    }
                }
                LabeledContent {
                    Link("Hall of Fame", destination: URL(string: "https://github.com/nicholaslegit-sys/deadfall/blob/main/SECURITY.md#hall-of-fame")!)
                } label: {
                    Text("Bug hunters")
                    Text("Everyone who found a hole and reported it privately is named in the bounty's Hall of Fame.")
                }
            } header: {
                SectionTitle(text: "Credits")
            }

            Section {
                LabeledContent {
                    Button("Uninstall Deadfall…") { uninstalling = true }.buttonStyle(.outlined).disabled(model.protection.busy)
                } label: {
                    Text("Uninstall Deadfall")
                    Text("Removes the helper and everything it set up, then the app. Your scan history and quarantine stay.")
                }
                if let m = uninstallProblem { Text(m).foregroundStyle(Palette.rust) }
            } header: {
                SectionTitle(text: "Uninstall")
            }
        }
        .formStyle(.grouped)
        .task { crashes = await Task.detached { Diagnostics.crashFiles() }.value }
        .sheet(item: $report) { ReportSheet(text: $0.text) }
        .confirmationDialog("Uninstall Deadfall?", isPresented: $uninstalling) {
            Button("Uninstall", role: .destructive) {
                let p = model.protection
                Task {
                    p.message = nil
                    if await p.uninstall() { NSApp.terminate(nil) } else { uninstallProblem = p.message }
                }
            }
        } message: {
            Text("Goes: the root helper, its startup file and log, its system folder /Library/Application Support/Deadfall with the catch log, the decoys, and the app. Stays: your scan history and quarantine in ~/Library/Application Support/Deadfall, so nothing you quarantined is lost. macOS asks for your password.")
        }
    }
}

private struct LogRow: View {
    let title: String
    let detail: String
    let url: URL

    var body: some View {
        let there = FileManager.default.fileExists(atPath: url.path)
        LabeledContent {
            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                .buttonStyle(.outlined).disabled(!there)
        } label: {
            Text(title)
            Text(there ? (url.path as NSString).abbreviatingWithTildeInPath : "Not there yet.")
                .textSelection(.enabled)
            Text(detail)
        }
    }
}

/// The report, exactly as it would be pasted. Copy, save, or copy and open GitHub's bug form: nothing goes anywhere until you post it.
private struct ReportSheet: View {
    let text: String
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Your report").font(.display(24)).offRegister(1.5).accessibilityAddTraits(.isHeader)
            Text("This is all of it. Nothing has left your Mac. GitHub's bug form opens with Deadfall's and macOS's versions filled in; paste the report into its Logs box, read it once more, and post it when you're ready.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SentText(text, height: 340)
            HStack {
                Button(copied ? "Copied" : "Copy", action: copy).buttonStyle(.outlined)
                Button("Save…", action: save).buttonStyle(.outlined)
                Spacer()
                Button("Done") { dismiss() }.buttonStyle(.outlined).keyboardShortcut(.cancelAction)
                Button("Copy and open GitHub") {
                    copy()
                    NSWorkspace.shared.open(Diagnostics.issue(protectionOn: model.protection.state == .on))
                }
                .buttonStyle(.inked).keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 640)
        .printed()
    }

    private func copy() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copied = true
    }

    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Deadfall report.txt"
        panel.allowedContentTypes = [.plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try text.write(to: url, atomically: true, encoding: .utf8) } catch { NSAlert(error: error).runModal() }
    }
}

// MARK: - The report

enum Diagnostics {
    struct Report: Identifiable { let id = UUID(); let text: String }

    static let home = URL(string: "https://github.com/nicholaslegit-sys/deadfall")!
    static let helperLog = URL(fileURLWithPath: "/Library/Logs/deadfalld.log")

    /// GitHub's bug form with what's safe to put in an address filled in. The report itself goes by clipboard: an address
    /// is handed to GitHub as soon as it opens, before you've decided to post anything.
    static func issue(protectionOn: Bool) -> URL {
        var c = URLComponents(url: home.appending(path: "issues/new"), resolvingAgainstBaseURL: false)!
        c.queryItems = [URLQueryItem(name: "template", value: "bug.yml"), URLQueryItem(name: "version", value: Telemetry.version),
                        URLQueryItem(name: "macos", value: macOS), URLQueryItem(name: "protection", value: protectionOn ? "Yes" : "No")]
        return c.url!
    }

    static var macOS: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion)" + (v.patchVersion > 0 ? ".\(v.patchVersion)" : "")
    }

    /// Crash reports of Deadfall's own, the same ones Telemetry would offer, as files to show in Finder.
    nonisolated static func crashFiles() -> [URL] {
        CrashReports.waiting(except: []).flatMap(\.keys).compactMap { key in
            let name = String(key[..<(key.lastIndex(of: " ") ?? key.endIndex)])
            return CrashReports.folders.map { $0.appending(path: name) }.first { FileManager.default.fileExists(atPath: $0.path) }
        }
    }

    @MainActor static func report(_ model: AppModel) -> String {
        let p = model.protection
        var lines = [
            "Deadfall report, made \(Date().formatted(.iso8601.year().month().day()))",
            "",
            "Deadfall \(Telemetry.version), macOS \(macOS), \(machine)",
            "Protection: \(p.state.word), \(p.activeDecoys.count) decoys out, helper \(FileManager.default.fileExists(atPath: Paths.daemonPlist) ? "installed" : "not installed")",
            "Download watch: \(p.watchDownloads ? "on" : "off"), signatures: \(model.db.totalSignatures)",
        ]
        lines += ["", "Helper's log, last 60 lines:"] + tail(helperLog, 60)
        lines += ["", "Last 20 catches:"] + tail(Paths.incidents, 20).map(catchLine)
        let crashes = CrashReports.waiting(except: [])
        lines += ["", "Crash reports of Deadfall's own, cut down the way Send crash reports cuts them:"]
            + (crashes.isEmpty ? ["(none)"] : crashes.prefix(3).map(\.json))
        return scrub(lines.joined(separator: "\n"))
    }

    private static var machine: String {
        var size = 0
        sysctlbyname("hw.machine", nil, &size, nil, 0)
        var b = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("hw.machine", &b, &size, nil, 0)
        return String(cString: b)
    }

    private static func tail(_ url: URL, _ n: Int) -> [String] {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return ["(couldn't read it, or it isn't there)"] }
        let all = text.split(whereSeparator: \.isNewline).map(String.init)
        return all.isEmpty ? ["(empty)"] : Array(all.suffix(n))
    }

    /// A catch, without what the program was started with: arguments can carry anything, tokens included.
    private static func catchLine(_ json: String) -> String {
        guard let i = try? JSONDecoder().decode(Incident.self, from: Data(json.utf8)) else { return json.hasPrefix("(") ? json : "(a line that didn't read)" }
        return "\(i.time) \(i.severity) \(i.rule) \(i.action): \(i.title). \(i.exe)" + (i.target.isEmpty ? "" : " → \(i.target)")
    }

    /// What stands in for what was taken out: names and folders, contact and network addresses, and IDs.
    static let redacted = "[REDACTED]", removed = "[REMOVED FOR PRIVACY]", classified = "[CLASSIFIED]"

    /// Takes out what identifies you or this Mac: home folders, your names, the Mac's names, email and network addresses, IDs.
    /// Each goes in as a stand-in character first and becomes its tag at the end, so a short name can't match inside a tag.
    nonisolated static func scrub(_ text: String, home: String = NSHomeDirectory(), names: [String] = userNames(), mac: [String] = macNames()) -> String {
        let name = "\u{E000}", contact = "\u{E001}", id = "\u{E002}"
        var s = text.replacingOccurrences(of: home, with: "~")
        s = s.replacing(#/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/#, with: contact)       // before names cut one up
        s = s.replacing(#//Users/(?!Shared/)[^/\s"']+/#, with: "/Users/" + name)
        for n in (mac + names).sorted(by: { $0.count > $1.count }) where n.count >= 3 {         // the Mac's name often has yours in it
            s = s.replacingOccurrences(of: n, with: name, options: .caseInsensitive)
        }
        s = s.replacing(#/\b[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\b/#.wordBoundaryKind(.simple), with: id)
        s = s.replacing(#/\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/#.wordBoundaryKind(.simple), with: contact)
        s = s.replacing(#/\b(?:\d{1,3}\.){3}\d{1,3}\b/#.wordBoundaryKind(.simple), with: contact)
        // IPv6, but not a time of day: it has a "::" or at least four colons.
        s = s.replacing(#/\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){1,6}:[0-9A-Fa-f]{1,4}\b/#.wordBoundaryKind(.simple)) { m in
            m.output.contains("::") || m.output.filter { $0 == ":" }.count >= 4 ? contact : String(m.output)
        }
        return s.replacingOccurrences(of: name, with: redacted).replacingOccurrences(of: contact, with: removed)
            .replacingOccurrences(of: id, with: classified)
    }

    /// Your account name, your full name, and each part of it.
    nonisolated static func userNames() -> [String] {
        [NSFullUserName(), NSUserName()] + NSFullUserName().split(separator: " ").map(String.init)
    }

    /// The Mac's name as you set it, and its local network name.
    nonisolated static func macNames() -> [String] {
        let local = SCDynamicStoreCopyLocalHostName(nil).map { $0 as String }
        return [SCDynamicStoreCopyComputerName(nil, nil).map { $0 as String }, local, local.map { $0 + ".local" }].compactMap { $0 }
            .sorted { $0.count > $1.count }
    }
}

private extension Protection.State {
    var word: String {
        switch self {
        case .off: "off"
        case .starting: "starting"
        case .on: "on"
        case .needsAccess: "on, waiting for Full Disk Access"
        case .failed: "stopped with an error"
        }
    }
}
