import SwiftUI
import CoreAudio
import CoreMediaIO
import CoreGraphics

/// Who is using the microphone, the camera, or watching the keyboard right now. Polled every few seconds:
/// each query is a handful of property reads, far cheaper than keeping listeners on every device.
@Observable @MainActor
final class Privacy {
    struct Watcher: Identifiable, Hashable {
        let pid: pid_t
        let path: String
        let signature: String
        let trusted: Bool
        var id: pid_t { pid }
        var name: String { appName(path) }
    }

    var microphone: [Watcher] = []
    var cameras: [String] = []          // names of cameras in use; macOS doesn't say by whom
    var keyboard: [Watcher] = []
    var alerts = UserDefaults.standard.object(forKey: "privacyAlerts") as? Bool ?? true {
        didSet { UserDefaults.standard.set(alerts, forKey: "privacyAlerts") }
    }
    var concerns: Int { (microphone + keyboard).filter { !$0.trusted }.count }
    /// Mic users that aren't macOS itself: Siri's listener keeps the mic open all the time.
    var recording: [Watcher] { microphone.filter { !$0.path.hasPrefix("/System/") } }

    private var timer: Timer?
    private var signatures: [String: Signature] = [:]
    private var started = false

    init() {
        refresh()
        started = true
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in Task { @MainActor in self?.refresh() } }
    }

    func refresh() {
        let mic = Self.microphonePIDs().map(watcher), cams = Self.camerasInUse(), keys = Self.keyboardTapPIDs().map(watcher)
        if started && alerts {
            for w in mic where !microphone.contains(where: { $0.pid == w.pid }) && !w.path.hasPrefix("/System/") {
                notify("\(w.name) is using your microphone", w.trusted ? w.path : "\(w.signature). If you didn't start it, end it from Activity Monitor.")
            }
            if cameras.isEmpty, let cam = cams.first { notify("Your camera turned on", "\(cam) is in use. If you didn't start a call, check what's running.") }
            for w in keys where !w.trusted && !keyboard.contains(where: { $0.pid == w.pid }) {
                notify("\(w.name) is watching your keyboard", "It isn't signed by a known developer. Keyloggers work this way.")
            }
        }
        microphone = mic; cameras = cams; keyboard = keys
    }

    private func watcher(_ pid: pid_t) -> Watcher {
        let path = processPath(pid)
        let sig = signatures[path] ?? { let s = path.isEmpty ? .unsigned : signature(of: URL(fileURLWithPath: path)); signatures[path] = s; return s }()
        return Watcher(pid: pid, path: path, signature: sig.label, trusted: sig.trusted)
    }

    // MARK: Microphone (CoreAudio process objects, macOS 14.2+)

    nonisolated static func microphonePIDs() -> [pid_t] {
        var addr = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyProcessObjectList,
                                              mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
        let system = AudioObjectID(kAudioObjectSystemObject)
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(system, &addr, 0, nil, &size) == noErr, size > 0 else { return [] }
        var objects = [AudioObjectID](repeating: 0, count: Int(size) / MemoryLayout<AudioObjectID>.size)
        guard AudioObjectGetPropertyData(system, &addr, 0, nil, &size, &objects) == noErr else { return [] }
        return objects.compactMap { obj in
            var running: UInt32 = 0, pid: pid_t = 0
            guard read(obj, kAudioProcessPropertyIsRunningInput, &running), running != 0,
                  read(obj, kAudioProcessPropertyPID, &pid), pid > 0 else { return nil }
            return pid
        }
    }

    private nonisolated static func read<T>(_ obj: AudioObjectID, _ selector: AudioObjectPropertySelector, _ value: inout T) -> Bool {
        var addr = AudioObjectPropertyAddress(mSelector: selector, mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
        var size = UInt32(MemoryLayout<T>.size)
        return AudioObjectGetPropertyData(obj, &addr, 0, nil, &size, &value) == noErr
    }

    // MARK: Camera (CoreMediaIO)

    nonisolated static func camerasInUse() -> [String] {
        func address(_ selector: Int) -> CMIOObjectPropertyAddress {
            CMIOObjectPropertyAddress(mSelector: CMIOObjectPropertySelector(selector), mScope: CMIOObjectPropertyScope(kCMIOObjectPropertyScopeGlobal),
                                      mElement: CMIOObjectPropertyElement(kCMIOObjectPropertyElementMain))
        }
        let system = CMIOObjectID(kCMIOObjectSystemObject)
        var addr = address(kCMIOHardwarePropertyDevices)
        var size: UInt32 = 0, used: UInt32 = 0
        guard CMIOObjectGetPropertyDataSize(system, &addr, 0, nil, &size) == noErr, size > 0 else { return [] }
        var devices = [CMIOObjectID](repeating: 0, count: Int(size) / MemoryLayout<CMIOObjectID>.size)
        guard CMIOObjectGetPropertyData(system, &addr, 0, nil, size, &used, &devices) == noErr else { return [] }
        return devices.compactMap { d in
            var running: UInt32 = 0
            var a = address(kCMIODevicePropertyDeviceIsRunningSomewhere)
            guard CMIOObjectGetPropertyData(d, &a, 0, nil, UInt32(MemoryLayout<UInt32>.size), &used, &running) == noErr, running != 0 else { return nil }
            var name: Unmanaged<CFString>?
            var n = address(kCMIOObjectPropertyName)
            CMIOObjectGetPropertyData(d, &n, 0, nil, UInt32(MemoryLayout<Unmanaged<CFString>?>.size), &used, &name)
            return name?.takeRetainedValue() as String? ?? "A camera"
        }
    }

    // MARK: Keyboard (event taps)

    /// Processes with an event tap on key presses: what keyloggers, and also launchers and window managers, install.
    nonisolated static func keyboardTapPIDs() -> [pid_t] {
        var count: UInt32 = 0
        guard CGGetEventTapList(0, nil, &count) == .success, count > 0 else { return [] }
        var taps = [CGEventTapInformation](repeating: CGEventTapInformation(), count: Int(count))
        guard CGGetEventTapList(count, &taps, &count) == .success else { return [] }
        let keys: CGEventMask = [CGEventType.keyDown, .keyUp].reduce(0) { $0 | (1 << $1.rawValue) }
        let me = getpid()
        return Array(Set(taps.prefix(Int(count)).filter { $0.enabled && $0.eventsOfInterest & keys != 0 && $0.tappingProcess != me }.map(\.tappingProcess)))
            .sorted()
    }
}

nonisolated func processPath(_ pid: pid_t) -> String {
    var buf = [CChar](repeating: 0, count: 4096)
    return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : ""
}

/// "Zoom" for /Applications/zoom.us.app/Contents/MacOS/zoom.us, the bare name for anything outside a bundle.
nonisolated func appName(_ path: String) -> String {
    if let r = path.range(of: ".app/", options: .backwards) {
        return ((String(path[..<r.lowerBound]) as NSString).lastPathComponent)
    }
    return (path as NSString).lastPathComponent.isEmpty ? "A process" : (path as NSString).lastPathComponent
}

// MARK: - View

struct PrivacyView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var p = model.privacy
        let live = !p.recording.isEmpty || !p.cameras.isEmpty
        Page(title: p.concerns > 0 ? "Something unsigned is listening." : live ? "Your mic or camera is in use." : "Nothing is listening.",
             subtitle: "Who is using your microphone and camera, and which programs can see every key you press. Checked every three seconds.") {
            Toggle("Alert me when something starts using the mic or camera, or an unsigned program watches the keyboard", isOn: $p.alerts)
                .toggleStyle(.switch).controlSize(.small)

            SectionTitle(text: "Microphone", detail: p.recording.isEmpty ? "No app is recording. macOS services that listen for “Hey Siri” show here too." : "Recording right now.")
            Ledger {
                if p.microphone.isEmpty { quiet("mic.slash.fill", "No program is recording audio.") }
                ForEach(p.microphone) { row($0, symbol: "mic.fill") }
            }

            SectionTitle(text: "Camera", detail: "macOS reports that a camera is on, not which program turned it on. The green light next to it means the same.")
            Ledger {
                if p.cameras.isEmpty { quiet("video.slash.fill", "Every camera is off.") }
                ForEach(p.cameras, id: \.self) { cam in
                    LedgerRow(symbol: "video.fill", tint: Palette.flare, title: cam, value: "In use") { EmptyView() }
                }
            }

            SectionTitle(text: "Keyboard watchers",
                         detail: "Programs with a tap on key presses. Launchers, text expanders and window managers need one; so do keyloggers.")
            Ledger {
                if p.keyboard.isEmpty { quiet("keyboard", "Nothing is watching key presses.") }
                ForEach(p.keyboard) { row($0, symbol: "keyboard.fill") }
            }
        }
    }

    private func quiet(_ symbol: String, _ text: String) -> some View {
        LedgerRow(symbol: symbol, tint: Palette.lichen, title: text, value: "") { EmptyView() }
    }

    private func row(_ w: Privacy.Watcher, symbol: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconTile(symbol: w.trusted ? symbol : "exclamationmark", hue: w.trusted ? .good : .warn, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(w.name).font(.headline)
                Text(w.path).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Text("Process \(w.pid). \(w.signature).").font(.caption).foregroundStyle(w.trusted ? AnyShapeStyle(.tertiary) : AnyShapeStyle(Palette.brass))
                if !w.trusted { VTLookup(path: w.path) }
            }
            Spacer(minLength: 12)
            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: w.path)]) }
                .buttonStyle(.glass).disabled(w.path.isEmpty)
        }
        .padding(.vertical, 12)
    }
}
