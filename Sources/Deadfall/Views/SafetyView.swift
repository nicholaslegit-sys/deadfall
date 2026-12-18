import SwiftUI
import AppKit

struct SafetyView: View {
    @Environment(AppModel.self) private var model
    @State private var busy = false
    @State private var message: String?
    @State private var restored: URL?
    @State private var confirmSnapshot = false
    @AppStorage("identityRecoverySteps") private var completed = 0
    private static let steps = [
        "Disconnect the affected Mac from the network. Use another trusted device for account recovery.",
        "Secure your primary email and Apple Account. Check recovery contacts, devices, forwarding and account rules.",
        "Revoke active sessions and unfamiliar OAuth grants at each provider. A local sign-out may leave other sessions active.",
        "Change exposed passwords. Enable passkeys or strong two-factor authentication and replace recovery codes.",
        "Revoke exposed API keys, cloud credentials and SSH keys at their providers. Review recent account activity.",
        "If wallet secrets were exposed, secure remaining funds using a new wallet on a trusted device.",
        "Remove persistence and verify the Mac before reconnecting. For a serious compromise, seek help with a clean reinstall."
    ]

    var body: some View {
        Page(title: "Safety & recovery", subtitle: "Review a project before opening it, recover an account or restore a file to a separate location.") {
            if !model.safety.integrityStatus.isEmpty {
                Label(model.safety.integrityStatus, systemImage: "exclamationmark.shield.fill").foregroundStyle(Palette.rust)
            }
            ProjectReviewView(monitor: model.safety.project)
            SectionTitle(text: "Identity recovery", detail: "For suspected credential theft. Progress stays on this Mac. Reset the list for a new incident.")
            ForEach(Self.steps.indices, id: \.self) { index in
                Toggle(Self.steps[index], isOn: Binding(get: { completed & (1 << index) != 0 }, set: { on in
                    if on { completed |= 1 << index } else { completed &= ~(1 << index) }
                })).toggleStyle(.checkbox).fixedSize(horizontal: false, vertical: true)
            }
            Button("Reset checklist") { completed = 0 }.buttonStyle(.outlined).disabled(completed == 0)
            DocumentRecoveryView(monitor: model.protection.documentRecovery)
            SectionTitle(text: "Recover documents", detail: "Make a local Time Machine snapshot before changes. macOS can remove local snapshots. Keep a separate offline backup. After an incident, select a regular file from a trusted backup that predates it.")
            HStack {
                Button("Create snapshot…") { confirmSnapshot = true }.buttonStyle(.outlined)
                Button("Restore a copy…") { restore() }.buttonStyle(.outlined)
                Button("Check backups") { model.selection = .hardening }.buttonStyle(.outlined)
                if busy { ProgressView().controlSize(.small) }
            }.disabled(busy)
            .confirmationDialog("Create a local Time Machine snapshot?", isPresented: $confirmSnapshot) {
                Button("Create snapshot") {
                    busy = true
                    Task {
                        let result = await shAsync("/usr/bin/tmutil", ["localsnapshot"])
                        message = result.ok ? result.out : "Snapshot failed. Check Time Machine settings and permissions."
                        busy = false
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
            if let message { Text(message).textSelection(.enabled) }
            if let restored {
                Button("Show verified copy in Finder") { NSWorkspace.shared.activateFileViewerSelecting([restored]) }.buttonStyle(.outlined)
            }
        }
    }

    private func pick(directory: Bool, prompt: String) -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = !directory
        panel.canChooseDirectories = directory
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        panel.prompt = prompt
        return panel.runModal() == .OK ? panel.url : nil
    }

    private func restore() {
        guard let source = pick(directory: false, prompt: "Select backup file"),
              let folder = pick(directory: true, prompt: "Save recovered copy here") else { return }
        busy = true
        restored = nil
        message = "Copying and verifying…"
        Task {
            do {
                let copy = try await Task.detached {
                    try RecoveryCopy.restore(source, into: folder, hash: { sha256(of: $0) })
                }.value
                restored = copy
                message = "SHA-256 matches the backup file. This checks the copy, not the safety of its contents. Scan before opening."
            } catch { message = "Restore failed. \(error.localizedDescription)" }
            busy = false
        }
    }
}

private struct DocumentRecoveryView: View {
    @Bindable var monitor: RecoveryMonitor
    @State private var removing: String?

    var body: some View {
        SectionTitle(text: "Ransomware recovery", detail: "Choose trusted versions of important documents before an incident. Deadfall saves encrypted copies on this Mac. When the helper reports damage to a protected path, automatic recovery saves a verified copy in a separate folder. It leaves the affected document untouched.")
        HStack {
            Button("Protect documents…") { Task { await monitor.choose() } }.buttonStyle(.outlined)
            if monitor.busy { ProgressView().controlSize(.small) }
            Toggle("Recover automatically", isOn: $monitor.automatic.locked())
                .toggleStyle(.switch).disabled(monitor.enrolled.isEmpty)
        }.disabled(monitor.busy)
        Text("One version per path • 64 MiB per document • 512 MiB total. A local vault can be deleted. Keep offline backups.")
            .font(.callout).foregroundStyle(.secondary)
        if !monitor.message.isEmpty { Text(monitor.message) }
        if let folder = monitor.recovered {
            Button("Show recovered files") { NSWorkspace.shared.open(folder) }.buttonStyle(.outlined)
        }
        if !monitor.enrolled.isEmpty {
            DisclosureGroup("Protected documents (\(monitor.enrolled.count))") {
                ForEach(monitor.enrolled, id: \.self) { path in
                    HStack {
                        Text((path as NSString).abbreviatingWithTildeInPath).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button("Recover a copy") {
                            Task {
                                guard await SettingsLock.shared.unlock("recover a document") else { return }
                                monitor.restore(path)
                            }
                        }.buttonStyle(.outlined).disabled(monitor.busy)
                        Button("Remove…") { removing = path }.buttonStyle(.outlined).disabled(monitor.busy)
                    }
                }
            }
            .confirmationDialog("Stop protecting \(((removing ?? "") as NSString).lastPathComponent)?", isPresented: Binding(
                get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { path in
                Button("Delete its saved version", role: .destructive) { Task { await monitor.remove(path) } }
            } message: { _ in
                Text("Its saved version is deleted and can't be recovered. The document itself isn't changed.")
            }
        }
    }
}

private struct ProjectReviewView: View {
    let monitor: ProjectMonitor

    var body: some View {
        SectionTitle(text: "Project and AI tools", detail: "Check project settings, automatic commands, permission grants, MCP servers and credential exposure. Watches one selected project every 30 seconds until you stop or quit. Only local checks run.")
        HStack {
            Button("Choose project…") {
                let panel = NSOpenPanel()
                panel.canChooseFiles = false
                panel.canChooseDirectories = true
                panel.prompt = "Review project"
                if panel.runModal() == .OK, let url = panel.url { Task { await monitor.choose(url) } }
            }
            if monitor.report != nil {
                Button(monitor.watching ? "Stop watching" : "Watch for changes") { Task { await monitor.toggle() } }
                Button("Check again") { Task { await monitor.refresh() } }
            }
            if monitor.checking { ProgressView().controlSize(.small) }
        }.buttonStyle(.outlined).disabled(monitor.checking)
        if let report = monitor.report {
            Text("\(monitor.folder?.lastPathComponent ?? "") • \(report.checked) files checked").font(.headline)
            if !monitor.changes.isEmpty {
                ForEach(monitor.changes, id: \.self) { change in
                    Label(change, systemImage: "exclamationmark.triangle").foregroundStyle(Palette.rust)
                }
                Button("Accept reviewed changes") { Task { await monitor.accept() } }.buttonStyle(.outlined)
            }
            if report.warnings.isEmpty {
                Text(report.checked == 0 ? "No supported files found." : "No matching review items. This check cannot establish that a project is safe.")
            }
            ForEach(report.warnings, id: \.self) { warning in
                Label(warning, systemImage: "exclamationmark.triangle")
            }
            if report.fingerprints["package-lock.json"] != nil {
                Button("Check npm archive against lockfile…") { Task { await monitor.verifyPackage() } }.buttonStyle(.outlined)
                if !monitor.packageStatus.isEmpty { Text(monitor.packageStatus).textSelection(.enabled) }
            }
        }
    }
}
