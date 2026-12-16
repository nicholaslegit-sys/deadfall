#if DEADFALL_FILTER
import SwiftUI
import AppKit
import UniformTypeIdentifiers
import SystemExtensions
import NetworkExtension

/// Rules live in macOS's filter preferences. Reload before edits and after every save.
@MainActor
final class NetworkGuard: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    static let shared = NetworkGuard()
    private static let identifier = "local.deadfall.app.filter"
    @Published var message = ""
    @Published var blocked = [String]()
    @Published var applications = [String]()
    @Published var lockUntil = Date.distantPast
    @Published var enabled = false
    @Published var busy = false

    func chooseApplication() async {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.prompt = "Block new connections"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let info = await Task.detached { Analysis.inspect(url) }.value
        guard let identifier = info.identifier, !identifier.isEmpty, info.signer.valid,
              identifier != Bundle.main.bundleIdentifier else {
            message = "Choose another application with a valid signing identifier."
            return
        }
        guard await SettingsLock.shared.unlock("block connections from " + identifier) else { return }
        await configure(blockApp: identifier)
    }

    func activate() {
        guard !busy else { return }
        busy = true
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Self.identifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in self.message = "Approve the network extension in System Settings." }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in self.message = error.localizedDescription; self.busy = false }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            self.busy = false
            if result == .completed { await self.configure(enable: true) }
            else { self.message = "Restart this Mac and enable the filter again." }
        }
    }

    func configure(enable: Bool? = nil, add: String? = nil, remove: String? = nil,
                   blockApp: String? = nil, allowApp: String? = nil, lockdown: Bool? = nil) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        let manager = NEFilterManager.shared()
        do {
            try await manager.loadFromPreferences()
            let provider = manager.providerConfiguration ?? NEFilterProviderConfiguration()
            guard provider.filterDataProviderBundleIdentifier == nil || provider.filterDataProviderBundleIdentifier == Self.identifier else {
                message = "A different provider owns this configuration."
                return
            }
            var policy = provider.vendorConfiguration ?? [:]
            var values = Set(policy["blocked"] as? [String] ?? [])
            var apps = Set(policy["applications"] as? [String] ?? [])
            if let blockApp { apps.insert(blockApp) }
            if let allowApp { apps.remove(allowApp) }
            if let lockdown { policy["lockUntil"] = lockdown ? Date().addingTimeInterval(900).timeIntervalSince1970 : 0.0 }
            if enable == false { policy.removeValue(forKey: "lockUntil") }
            if let add {
                guard let ip = FilterPolicy.address(add) else { message = "Enter one numeric IPv4 or IPv6 address."; return }
                values.insert(ip)
            }
            if let remove { values.remove(remove) }
            if enable != nil || add != nil || remove != nil || blockApp != nil || allowApp != nil || lockdown != nil {
                provider.filterSockets = true
                provider.filterDataProviderBundleIdentifier = Self.identifier
                policy["blocked"] = values.sorted()
                policy["applications"] = apps.sorted()
                provider.vendorConfiguration = policy
                manager.providerConfiguration = provider
                manager.localizedDescription = "Deadfall Network Guard"
                if let enable { manager.isEnabled = enable }
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            }
            enabled = manager.isEnabled
            blocked = manager.providerConfiguration?.vendorConfiguration?["blocked"] as? [String] ?? []
            applications = manager.providerConfiguration?.vendorConfiguration?["applications"] as? [String] ?? []
            lockUntil = Date(timeIntervalSince1970: manager.providerConfiguration?.vendorConfiguration?["lockUntil"] as? Double ?? 0)
            message = enabled ? "Filter enabled in macOS settings. Existing connections stay open." : "Filter disabled."
        } catch { message = error.localizedDescription }
    }
}

struct NetworkGuardView: View {
    @ObservedObject private var guardModel = NetworkGuard.shared
    @State private var address = ""
    var body: some View {
        SectionTitle(text: "Network Guard", detail: "Experimental. Blocks new outbound sockets by IP or app signing identifier. Every copy with a matching identifier is affected. Helpers with different identifiers need separate rules.")
        HStack {
            Button(guardModel.enabled ? "Disable filter" : "Enable filter") {
                Task {
                    guard await SettingsLock.shared.unlock("change the network filter") else { return }
                    if guardModel.enabled { await guardModel.configure(enable: false) }
                    else { guardModel.activate() }
                }
            }
            TextField("IPv4 or IPv6 address", text: $address)
            Button("Block address") {
                let value = address
                Task {
                    guard await SettingsLock.shared.unlock("block a network address") else { return }
                    await guardModel.configure(add: value)
                }
            }.disabled(!guardModel.enabled || FilterPolicy.address(address) == nil)
        }.buttonStyle(.outlined).disabled(guardModel.busy)
        Text(guardModel.message).foregroundStyle(.secondary).task { await guardModel.configure() }
        if guardModel.enabled {
            Button("Block an application…") { Task { await guardModel.chooseApplication() } }
                .buttonStyle(.outlined).disabled(guardModel.busy)
            TimelineView(.periodic(from: .now, by: 1)) { clock in
                let active = guardModel.lockUntil > clock.date
                HStack {
                    Button(active ? "End lockdown" : "Lock down for 15 minutes") {
                        Task {
                            guard await SettingsLock.shared.unlock("change emergency network lockdown") else { return }
                            await guardModel.configure(lockdown: !active)
                        }
                    }.buttonStyle(.outlined).disabled(guardModel.busy)
                    if active { Text(guardModel.lockUntil, style: .timer) }
                }
            }
            Text("Lockdown blocks new outbound sockets for every app, including system services. Existing connections can continue. Disconnect the network for immediate isolation.")
                .font(.callout).foregroundStyle(.secondary)
        }
        ForEach(guardModel.applications, id: \.self) { identifier in
            HStack {
                Text(identifier)
                Spacer()
                Button("Remove app rule") {
                    Task {
                        guard await SettingsLock.shared.unlock("remove an application block") else { return }
                        await guardModel.configure(allowApp: identifier)
                    }
                }.buttonStyle(.outlined).disabled(guardModel.busy)
            }
        }
        ForEach(guardModel.blocked, id: \.self) { ip in
            HStack {
                Text(ip)
                Spacer()
                Button("Remove") {
                    Task {
                        guard await SettingsLock.shared.unlock("remove a network block") else { return }
                        await guardModel.configure(remove: ip)
                    }
                }.buttonStyle(.outlined).disabled(guardModel.busy)
            }
        }
    }
}
#endif
