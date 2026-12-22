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
            for w in keys where !w.trusted && !keyboard.contains(where: { $0.pid == w.pid }) && !Drill.itself(w.path) {
                notify("\(w.name) is watching your keyboard", "It isn't signed by a known developer. Keyloggers work this way.")
            }
        }
        if started {
            // An untrusted program newly on the keyboard or the microphone; the same program file counts once.
            let before = Set((microphone + keyboard).map(\.pid))
            for w in mic + keys where !w.trusted && !before.contains(w.pid) { Telemetry.shared.caught("unsigned-listener", once: digest(w.path)?.hex, from: w.path) }
        }
        microphone = mic; cameras = cams; keyboard = keys
    }

    private func watcher(_ pid: pid_t) -> Watcher {
        let path = processPath(pid)
        // By the file, not only its path: a program replaced at the same path is read again.
        var st = stat()
        let key = stat(path, &st) == 0 ? "\(path) \(st.st_ino) \(st.st_mtimespec.tv_sec).\(st.st_mtimespec.tv_nsec)" : path
        let sig = signatures[key] ?? { let s = path.isEmpty ? .unsigned : signature(of: URL(fileURLWithPath: path)); signatures[key] = s; return s }()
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

    private nonisolated static func read<T: BitwiseCopyable>(_ obj: AudioObjectID, _ selector: AudioObjectPropertySelector, _ value: inout T) -> Bool {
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
        let flagged = model.audits.grants.filter { $0.flag != nil }.count
        Page(title: p.concerns > 0 ? "Something unsigned is listening." : live ? "Your mic or camera is in use."
                    : flagged > 0 ? "Nothing is listening, but \(flagged == 1 ? "a permission needs" : "\(flagged) permissions need") a look." : "Nothing is listening.",
             subtitle: "Who is using your microphone and camera, and which programs can see every key you press. Checked every three seconds.") {
            Toggle("Alert me when something starts using the mic or camera, or an unsigned program watches the keyboard", isOn: $p.alerts.locked())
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
                    LedgerRow(symbol: "video.fill", tone: .alarm, title: cam, value: "In use") { EmptyView() }
                }
            }

            SectionTitle(text: "Keyboard watchers",
                         detail: "Programs with a tap on key presses. Launchers, text expanders and window managers need one; so do keyloggers.")
            Ledger {
                if p.keyboard.isEmpty { quiet("keyboard", "Nothing is watching key presses.") }
                ForEach(p.keyboard) { row($0, symbol: "keyboard.fill") }
            }

            SectionTitle(text: "Permissions",
                         detail: "Apps you've allowed to read all your files, see your screen or keys, use the camera or microphone, or control other apps. Read from macOS's own records; change them in System Settings.")
            permissions
        }
    }

    @ViewBuilder private var permissions: some View {
        let a = model.audits
        let settings = "x-apple.systempreferences:com.apple.preference.security?"
        if a.grantsBlocked {
            Text("macOS lets Deadfall read its permission records only with Full Disk Access. Give Deadfall Full Disk Access in System Settings, then check again.")
                .foregroundStyle(Palette.ink).fixedSize(horizontal: false, vertical: true)
        }
        Ledger {
            if a.grants.isEmpty && !a.grantsBlocked { quiet("hand.raised.slash.fill", "No app holds these permissions.") }
            // The odd ones come first; past eight, plain lines behind "+N more"
            ForEach(a.grants.prefix(8)) { g in
                LedgerRow(symbol: g.flag == nil ? "hand.raised.fill" : "exclamationmark", tone: g.flag == nil ? .calm : .ink,
                          title: g.name, value: g.powers.joined(separator: ", ") + "\n" + note(g)) {
                    Button("Review in System Settings") { NSWorkspace.shared.open(URL(string: settings + g.anchor)!) }.buttonStyle(.outlined)
                }
            }
            if a.grants.count > 8 {
                MoreRows(items: Array(a.grants.dropFirst(8))) { g in
                    HStack(spacing: 8) {
                        Image(systemName: g.flag == nil ? "hand.raised.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(g.flag == nil ? Palette.slateInk : Palette.ink).frame(width: 16)
                        Text(g.name).truncationMode(.middle)
                        Spacer(minLength: 8)
                        Text(g.powers.joined(separator: ", ")).foregroundStyle(.secondary)
                    }
                    .help(note(g))
                    .contextMenu { Button("Review in System Settings") { NSWorkspace.shared.open(URL(string: settings + g.anchor)!) } }
                }
            }
        }
        HStack {
            if a.grantsBlocked {
                Button("Open Full Disk Access") { NSWorkspace.shared.open(URL(string: settings + "Privacy_AllFiles")!) }.buttonStyle(.inked)
            }
            Button("Check again") { Task { await a.refreshAll() } }.buttonStyle(.outlined).disabled(a.loading)
        }
    }

    private func note(_ g: Footholds.Grant) -> String {
        g.flag ?? g.signature?.label ?? "Not on this Mac any more. If you removed it, you can remove its permission too."
    }

    private func quiet(_ symbol: String, _ text: String) -> some View {
        LedgerRow(symbol: symbol, tone: .calm, title: text, value: "") { EmptyView() }
    }

    private func row(_ w: Privacy.Watcher, symbol: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconTile(symbol: w.trusted ? symbol : "exclamationmark", tone: w.trusted ? .calm : .ink, size: 32)
            VStack(alignment: .leading, spacing: 4) {
                Text(w.name).font(.headline)
                Text(w.path).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Text("Process \(w.pid). \(w.signature).").font(.caption).foregroundStyle(w.trusted ? AnyShapeStyle(.tertiary) : AnyShapeStyle(Palette.ink))
                if !w.trusted { VTLookup(path: w.path) }
            }
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 8) {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: w.path)]) }
                    .buttonStyle(.outlined).disabled(w.path.isEmpty)
                if !w.trusted {
                    Button("End it", role: .destructive) { kill(w.pid, SIGKILL); model.privacy.refresh() }
                        .buttonStyle(.alarm)
                }
            }
        }
        .padding(.vertical, 12)
    }
}

// MARK: - Crypto miners

/// Finds crypto miners among your own processes, even with the helper off. Every 5 s it reads each process's
/// CPU time. A busy process started with mining settings is flagged at once; an unsigned one that keeps
/// more than 1.5 cores busy for a minute is flagged too. The helper, when on, freezes miners as they start.
@Observable @MainActor
final class MinerWatch {
    struct Suspect: Identifiable {
        let pid: pid_t
        let path: String
        let reason: String
        var cores: Double
        var id: pid_t { pid }
        var name: String { appName(path) }
    }

    var suspects: [Suspect] = []
    private var last: [pid_t: (cpu: UInt64, at: UInt64)] = [:]
    private var hot: [pid_t: Int] = [:]
    private var timer: Timer?

    init() {
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in Task { @MainActor in self?.tick() } }
    }

    func end(_ s: Suspect) {
        kill(s.pid, SIGKILL)
        suspects.removeAll { $0.pid == s.pid }
    }

    private func tick() {
        var pids = [Int32](repeating: 0, count: 8192)
        let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        let now = mach_absolute_time()
        var seen: [pid_t: (cpu: UInt64, at: UInt64)] = [:]
        for pid in pids.prefix(Int(max(n, 0))) where pid > 0 && pid != getpid() {
            var ru = rusage_info_v2()
            let ok = withUnsafeMutablePointer(to: &ru) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(pid, RUSAGE_INFO_V2, $0) } }
            guard ok == 0 else { continue }                            // other users' processes: the helper covers those
            let cpu = ru.ri_user_time + ru.ri_system_time
            seen[pid] = (cpu, now)
            guard let prev = last[pid], now > prev.at, cpu >= prev.cpu else { continue }
            let cores = Double(cpu - prev.cpu) / Double(now - prev.at)      // both in mach ticks
            if let i = suspects.firstIndex(where: { $0.pid == pid }) { suspects[i].cores = cores; continue }
            guard cores > 0.5 else { hot[pid] = 0; continue }
            let path = processPath(pid)
            guard !path.isEmpty, !["/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/"].contains(where: path.hasPrefix) else { continue }
            var reason: String?
            if Self.looksLikeMiner(Self.arguments(pid)) {
                reason = "Started with crypto-mining settings."
                Telemetry.shared.caught("miner-watch", once: digest(path)?.hex, from: path)       // only busy-and-unsigned isn't proof enough to count
            } else if cores > 1.5, !Self.toolchain(path) {
                hot[pid, default: 0] += 1
                if hot[pid]! >= 12, !trusted(path) {
                    reason = "Kept \(String(format: "%.1f", cores)) cores busy for a minute with no developer signature."
                }
            }
            guard let reason else { continue }
            suspects.append(Suspect(pid: pid, path: path, reason: reason, cores: cores))
            if !Drill.itself(path) { notify("\(appName(path)) looks like a crypto miner", reason + " Open Deadfall to end it.") }
        }
        last = seen
        suspects.removeAll { seen[$0.pid] == nil }
        hot = hot.filter { seen[$0.key] != nil }
    }

    /// Homebrew's and rustup's own builds are ad-hoc signed and stay busy for minutes (ffmpeg, node, rustc), so only
    /// mining settings count against them. // Limit: /opt/homebrew is yours to write, so a miner put there with its
    /// settings in a config file isn't flagged here.
    nonisolated static func toolchain(_ path: String) -> Bool {
        ["/opt/homebrew/", "/usr/local/Cellar/", Paths.home.path + "/.rustup/"].contains(where: path.hasPrefix)
    }

    /// Signature verdicts by program and modified time: checking one reads the whole program, too slow for every 5 s.
    private var verdicts: [String: Bool] = [:]
    private func trusted(_ path: String) -> Bool {
        var st = stat()
        guard stat(path, &st) == 0 else { return false }
        let key = "\(path) \(st.st_mtimespec.tv_sec).\(st.st_mtimespec.tv_nsec)"
        if let v = verdicts[key] { return v }
        let v = signature(of: URL(fileURLWithPath: path)).trusted
        verdicts[key] = v
        return v
    }

    nonisolated static let minerNames: Set<String> = ["xmrig", "xmr-stak", "minerd", "cpuminer", "ccminer", "nbminer", "t-rex", "lolminer",
                                                      "phoenixminer", "ethminer", "nanominer", "srbminer-multi", "gminer", "teamredminer"]

    nonisolated static func looksLikeMiner(_ args: [String]) -> Bool {
        let joined = args.joined(separator: " ").lowercased()
        return minerNames.contains((args.first.map { ($0 as NSString).lastPathComponent } ?? "").lowercased())
            || ["stratum+tcp://", "stratum+ssl://", "stratum2+tcp://", "--donate-level"].contains(where: joined.contains)
    }

    /// The program path and arguments a process was started with (KERN_PROCARGS2: argc, exec path, then argv).
    nonisolated static func arguments(_ pid: pid_t) -> [String] {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return [] }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return [] }
        let argc = Int(buf.withUnsafeBytes { $0.load(as: Int32.self) })
        let parts = buf[4..<size].split(separator: 0, omittingEmptySubsequences: true).map { String(decoding: $0, as: UTF8.self) }
        return Array(parts.dropFirst().prefix(argc))
    }
}
