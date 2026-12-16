#if DEADFALL_FILTER
import SwiftUI
import SystemExtensions
import NetworkExtension

/// Rules live in macOS's filter preferences. Reload before edits and after every save.
@MainActor
final class NetworkGuard: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    static let shared = NetworkGuard()
    private static let identifier = "local.deadfall.app.filter"
    @Published var message = ""
    @Published var blocked = [String]()
    @Published var enabled = false
    @Published var busy = false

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

    func configure(enable: Bool? = nil, add: String? = nil, remove: String? = nil) async {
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
            var values = Set(provider.vendorConfiguration?["blocked"] as? [String] ?? [])
            if let add {
                guard let ip = FilterPolicy.address(add) else { message = "Enter one numeric IPv4 or IPv6 address."; return }
                values.insert(ip)
            }
            if let remove { values.remove(remove) }
            if enable != nil || add != nil || remove != nil {
                provider.filterSockets = true
                provider.filterDataProviderBundleIdentifier = Self.identifier
                provider.vendorConfiguration = ["blocked": values.sorted()]
                manager.providerConfiguration = provider
                manager.localizedDescription = "Deadfall Network Guard"
                if let enable { manager.isEnabled = enable }
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            }
            enabled = manager.isEnabled
            blocked = manager.providerConfiguration?.vendorConfiguration?["blocked"] as? [String] ?? []
            message = enabled ? "Filter enabled in macOS settings. Existing connections stay open." : "Filter disabled."
        } catch { message = error.localizedDescription }
    }
}

struct NetworkGuardView: View {
    @ObservedObject private var guardModel = NetworkGuard.shared
    @State private var address = ""
    var body: some View {
        SectionTitle(text: "Network Guard", detail: "Experimental. Denies new outbound sockets to exact IP addresses for all apps. A shared address may affect several services. No traffic contents are inspected.")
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
