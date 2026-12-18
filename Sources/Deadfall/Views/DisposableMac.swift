#if DEADFALL_VM && arch(arm64)
import AppKit
import SwiftUI
import Virtualization

/// Boot a disposable copy of a powered-off, trusted macOS VM. Never attach the original disk.
@MainActor
final class DisposableMac: NSObject, ObservableObject, VZVirtualMachineDelegate, NSWindowDelegate {
    static let shared = DisposableMac()
    @Published var status = ""
    @Published var busy = false
    private var machine: VZVirtualMachine?
    private var window: NSWindow?
    private var working: URL?

    nonisolated private static func clone(_ base: URL) throws -> URL {
        let fm = FileManager.default
        let copy = fm.temporaryDirectory.appendingPathComponent("deadfall-vm-\(UUID())")
        try fm.createDirectory(at: copy, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do {
            for name in ["Disk.img", "AuxiliaryStorage", "HardwareModel", "MachineIdentifier"] {
                let source = base.appendingPathComponent(name)
                let target = copy.appendingPathComponent(name)
                guard try fm.attributesOfItem(atPath: source.path)[.type] as? FileAttributeType == .typeRegular else {
                    throw CocoaError(.fileReadUnsupportedScheme)
                }
                try fm.copyItem(at: source, to: target)
                guard try fm.attributesOfItem(atPath: target.path)[.type] as? FileAttributeType == .typeRegular else {
                    throw CocoaError(.fileReadCorruptFile)
                }
            }
            return copy
        } catch {
            try? fm.removeItem(at: copy)
            throw error
        }
    }

    func choose() {
        guard !busy, VZVirtualMachine.isSupported else { status = "Virtualization unavailable."; return }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.treatsFilePackagesAsDirectories = true
        panel.prompt = "Copy and boot offline"
        guard panel.runModal() == .OK, let base = panel.url else { return }
        busy = true
        status = "Preparing a private disk copy…"
        Task {
            do {
                let work = try await Task.detached { try Self.clone(base) }.value
                working = work
                let platform = VZMacPlatformConfiguration()
                guard let hardware = VZMacHardwareModel(dataRepresentation: try Data(contentsOf: work.appendingPathComponent("HardwareModel"))),
                      hardware.isSupported,
                      let id = VZMacMachineIdentifier(dataRepresentation: try Data(contentsOf: work.appendingPathComponent("MachineIdentifier")))
                else { throw CocoaError(.fileReadCorruptFile) }
                platform.hardwareModel = hardware
                platform.machineIdentifier = id
                platform.auxiliaryStorage = VZMacAuxiliaryStorage(contentsOf: work.appendingPathComponent("AuxiliaryStorage"))
                let config = VZVirtualMachineConfiguration()
                config.platform = platform
                config.bootLoader = VZMacOSBootLoader()
                config.cpuCount = max(2, VZVirtualMachineConfiguration.minimumAllowedCPUCount)
                config.memorySize = max(4 * 1024 * 1024 * 1024, VZVirtualMachineConfiguration.minimumAllowedMemorySize)
                let disk = try VZDiskImageStorageDeviceAttachment(url: work.appendingPathComponent("Disk.img"), readOnly: false)
                config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
                config.networkDevices = []
                config.directorySharingDevices = []
                let graphics = VZMacGraphicsDeviceConfiguration()
                graphics.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1440, heightInPixels: 900, pixelsPerInch: 110)]
                config.graphicsDevices = [graphics]
                config.keyboards = [VZUSBKeyboardConfiguration()]
                config.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
                try config.validate()
                let vm = VZVirtualMachine(configuration: config)
                machine = vm
                vm.delegate = self
                let view = VZVirtualMachineView(frame: NSRect(x: 0, y: 0, width: 1000, height: 625))
                view.virtualMachine = vm
                let screen = NSWindow(contentRect: view.frame, styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
                screen.isReleasedWhenClosed = false
                screen.delegate = self
                screen.title = "Deadfall • Offline disposable Mac"
                screen.contentView = view
                window = screen
                try await vm.start()
                screen.center()
                screen.makeKeyAndOrderFront(nil)
                status = "Offline VM running. Shut down the guest to discard this session."
            } catch { finish(error.localizedDescription) }
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard let vm = machine else { return true }
        do { try vm.requestStop() } catch { status = error.localizedDescription }
        return false
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) { finish("Guest stopped.") }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) { finish(error.localizedDescription) }

    private func finish(_ message: String) {
        window?.delegate = nil
        window?.close()
        window = nil
        machine = nil
        busy = false
        status = message
        if let working {
            do { try FileManager.default.removeItem(at: working) }
            catch { status += " Remove the leftover copy at \(working.path)." }
        }
        working = nil
    }
}

struct DisposableMacView: View {
    @ObservedObject private var vm = DisposableMac.shared
    var body: some View {
        SectionTitle(text: "Offline virtual Mac", detail: "Select a trusted, powered-off VM template with test files already inside. Boots a copy without a network adapter, shared folders or clipboard integration. Shut down before quitting Deadfall.")
        Button("Choose VM template…") { vm.choose() }.buttonStyle(.outlined).disabled(vm.busy)
        if !vm.status.isEmpty { Text(vm.status).foregroundStyle(.secondary) }
    }
}
#endif
