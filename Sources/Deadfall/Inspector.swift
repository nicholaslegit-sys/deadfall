import Foundation

/// Everything inside an app or a file, part by part: each part's signature, entitlements, architectures and the
/// libraries it loads. Also two Objective-See checks: What's Your Sign (any file's signature) and
/// Dylib Hijack Scanner (a library the app looks for in a folder any program running as you can write).
enum Inspector {
    struct Part: Identifiable, Hashable {
        let url: URL
        let kind: String
        let executable: URL?        // the code itself; nil for a bundle with none
        let host: URL?              // the program that runs it, for @executable_path
        var children: [Part]?
        var id: String { url.path }
        var name: String { url.lastPathComponent }
        var all: [Part] { [self] + (children ?? []).flatMap(\.all) }
    }

    static let kinds = ["app": "App", "framework": "Framework", "xpc": "XPC service", "appex": "App extension",
                        "bundle": "Plug-in", "plugin": "Plug-in", "kext": "Kernel extension", "systemextension": "System extension",
                        "qlgenerator": "Quick Look plug-in", "mdimporter": "Spotlight importer", "saver": "Screen saver", "prefPane": "Settings pane"]
    /// Parts loaded into another program rather than run on their own.
    static let loaded: Set = ["Framework", "Plug-in", "Library", "Kernel extension", "Quick Look plug-in", "Spotlight importer",
                              "Screen saver", "Settings pane", "Folder", "File"]

    /// The bundle as a tree: every nested bundle, and every loose program or library, wherever it sits.
    nonisolated static func tree(_ url: URL, host: URL? = nil) -> Part {
        let isDir = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
        let main = isDir ? Bundle(url: url)?.executableURL?.resolvingSymlinksInPath() : (Analysis.machO(url.path) ? url : nil)
        let ext = url.pathExtension, parent = url.deletingLastPathComponent().path
        let kind = parent.hasSuffix("Library/LoginItems") ? "Login item" : parent.hasSuffix("Library/LaunchServices") ? "Administrator helper"
            : kinds[ext] ?? (["dylib", "so"].contains(ext) ? "Library" : isDir ? "Folder" : main != nil ? "Program" : "File")
        let runner = loaded.contains(kind) ? host ?? main : main
        guard isDir else { return Part(url: url, kind: kind, executable: main, host: runner) }
        var kids: [Part] = []
        let keys: [URLResourceKey] = [.isDirectoryKey, .isSymbolicLinkKey, .isExecutableKey]
        let walk = FileManager.default.enumerator(at: url, includingPropertiesForKeys: keys)
        while let item = walk?.nextObject() as? URL {
            let v = try? item.resourceValues(forKeys: Set(keys))
            if v?.isSymbolicLink == true { continue }
            if v?.isDirectory == true {
                if kinds[item.pathExtension] != nil { walk?.skipDescendants(); kids.append(tree(item, host: runner)) }
                continue
            }
            guard item.resolvingSymlinksInPath().path != main?.path, v?.isExecutable == true || ["dylib", "so"].contains(item.pathExtension),
                  Analysis.machO(item.path) else { continue }
            kids.append(tree(item, host: runner))
        }
        return Part(url: url, kind: kind, executable: main, host: runner,
                    children: kids.isEmpty ? nil : kids.sorted { ($0.kind, $0.name) < ($1.kind, $1.name) })
    }

    // MARK: Mach-O

    struct MachO {
        var arches: [String] = []
        var minOS: String?, sdk: String?
        var libraries: [(name: String, weak: Bool)] = []
        var rpaths: [String] = []
    }

    /// Reads a program's header and load commands: what it's built for and which libraries it asks dyld for.
    nonisolated static func machO(_ url: URL) -> MachO? {
        guard let d = try? Data(contentsOf: url, options: .alwaysMapped), d.count >= 28 else { return nil }
        func u32(_ o: Int, big: Bool = false) -> Int {
            guard o >= 0, o + 4 <= d.count else { return 0 }
            let v = d.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: o, as: UInt32.self) }
            return Int(big ? v.bigEndian : v.littleEndian)
        }
        func text(_ p: Int, _ size: Int) -> String {
            let o = p + u32(p + 8)
            return o < p + size ? String(decoding: d[o..<(p + size)].prefix { $0 != 0 }, as: UTF8.self) : ""
        }
        func version(_ v: Int) -> String { "\(v >> 16).\(v >> 8 & 0xff)" + (v & 0xff > 0 ? ".\(v & 0xff)" : "") }
        var slices = [0]
        let magic = u32(0, big: true)
        if magic == 0xcafebabe || magic == 0xcafebabf, (1...16).contains(u32(4, big: true)) {
            let wide = magic == 0xcafebabf
            slices = (0..<u32(4, big: true)).map { u32(8 + $0 * (wide ? 32 : 20) + (wide ? 12 : 8), big: true) }
        }
        var out = MachO()
        for s in slices {
            let m = u32(s)
            guard m == 0xfeedfacf || m == 0xfeedface else { continue }
            let cpu = u32(s + 4), sub = u32(s + 8) & 0xff
            out.arches.append([0x100000c: sub == 2 ? "arm64e" : "arm64", 0x1000007: "x86_64", 7: "i386", 0x200000c: "arm64_32"][cpu] ?? "cpu \(cpu)")
            guard out.arches.count == 1 else { continue }   // ponytail: libraries from the first slice only; slices rarely differ
            var p = s + (m == 0xfeedfacf ? 32 : 28)
            for _ in 0..<min(u32(s + 16), 4096) {
                let cmd = u32(p), size = u32(p + 4)
                guard size >= 8, p + size <= d.count else { break }
                switch cmd {
                case 0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023: out.libraries.append((text(p, size), cmd == 0x80000018))
                case 0x8000001c: out.rpaths.append(text(p, size))
                case 0x32: (out.minOS, out.sdk) = (version(u32(p + 12)), version(u32(p + 16)))
                case 0x24: (out.minOS, out.sdk) = (version(u32(p + 8)), version(u32(p + 12)))
                default: break
                }
                p += size
            }
        }
        return out.arches.isEmpty ? nil : out
    }

    // MARK: Dylib hijacking

    nonisolated static func expand(_ s: String, loader: URL, executable: URL) -> String {
        s.replacingOccurrences(of: "@loader_path", with: loader.deletingLastPathComponent().path)
         .replacingOccurrences(of: "@executable_path", with: executable.deletingLastPathComponent().path)
    }

    /// Where dyld looks for a library, in order. For @rpath it tries each run-path in turn and takes the first file there.
    nonisolated static func candidates(_ name: String, loader: URL, executable: URL, rpaths: [String]) -> [String] {
        guard name.hasPrefix("@rpath/") else { return [URL(fileURLWithPath: expand(name, loader: loader, executable: executable)).standardized.path] }
        return rpaths.map { URL(fileURLWithPath: $0).appending(path: String(name.dropFirst(7))).standardized.path }
    }

    /// The DHS check: a place dyld looks before the real library, or a missing optional one, that a program running as you can write to.
    nonisolated static func hijack(_ name: String, weak: Bool, candidates: [String], exists: (String) -> Bool, writable: (String) -> Bool) -> String? {
        let found = candidates.firstIndex(where: exists)
        let before = found.map { Array(candidates[..<$0]) } ?? (weak ? candidates : [])
        guard let spot = before.first(where: writable) else { return nil }
        let file = (name as NSString).lastPathComponent, dir = ((spot as NSString).deletingLastPathComponent as NSString).abbreviatingWithTildeInPath
        return found == nil ? "It looks for “\(file)” in \(dir), where there's none, and any program running as you could put one there."
                            : "It looks for “\(file)” in \(dir) before the real copy, and any program running as you could put one there."
    }

    nonisolated static func onDisk(_ path: String) -> Bool {
        // macOS's own libraries live in the shared cache, not as files.
        path.hasPrefix("/usr/lib/") || path.hasPrefix("/System/") || FileManager.default.fileExists(atPath: path)
    }

    nonisolated static func writable(_ path: String) -> Bool {
        var dir = (path as NSString).deletingLastPathComponent
        while dir.count > 1 && !FileManager.default.fileExists(atPath: dir) { dir = (dir as NSString).deletingLastPathComponent }
        return !dir.hasPrefix("/System") && !dir.hasPrefix("/usr/") && FileManager.default.isWritableFile(atPath: dir)
    }

    // MARK: One part

    struct Details {
        var code = Analysis.Code()
        var macho: MachO?
        var libraries: [(name: String, weak: Bool, path: String?)] = []
        var hijacks: [String] = []
        var libraryCheck = false        // macOS loads only libraries signed by Apple or the same developer
        var sandboxed = false
        var info: [(String, String)] = []
        var gatekeeper: (accepted: Bool, source: String?, origin: String?)?
        var package: String?            // pkgutil's word on an installer package
    }

    nonisolated static func details(_ part: Part) -> Details {
        var d = Details()
        if ["pkg", "mpkg"].contains(part.url.pathExtension) {
            d.package = sh("/usr/sbin/pkgutil", ["--check-signature", part.url.path]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        d.code = Analysis.inspect(part.url)
        let e = d.code.entitlements
        d.sandboxed = e["com.apple.security.app-sandbox"] as? Bool == true
        // macOS's own programs load only macOS libraries.
        d.libraryCheck = d.code.signer == .apple || d.code.flags & 0x2000 != 0 || (d.code.runtime && e["com.apple.security.cs.disable-library-validation"] as? Bool != true)
        let i = Bundle(url: part.url)?.infoDictionary ?? [:]
        let version = [i["CFBundleShortVersionString"], i["CFBundleVersion"]].compactMap { $0 as? String }
        d.info = [("Bundle ID", i["CFBundleIdentifier"] as? String),
                  ("Version", version.isEmpty ? nil : version.count == 2 && version[0] != version[1] ? "\(version[0]) (\(version[1]))" : version[0]),
                  ("Needs macOS", i["LSMinimumSystemVersion"] as? String),
                  ("Dock icon", i["LSUIElement"] as? Bool == true || i["LSBackgroundOnly"] as? Bool == true ? "None, it runs in the background or the menu bar" : nil),
                  ("Copyright", i["NSHumanReadableCopyright"] as? String)].compactMap { k, v in v.map { (k, $0) } }
        guard let exe = part.executable, let m = machO(exe) else { return d }
        d.macho = m
        let host = part.host ?? exe
        // The run-path list dyld builds: this image's own, then the program's that loaded it.
        let rpaths = m.rpaths.map { expand($0, loader: exe, executable: host) }
            + (host == exe ? [] : (machO(host)?.rpaths ?? []).map { expand($0, loader: host, executable: host) })
        for lib in m.libraries {
            let c = candidates(lib.name, loader: exe, executable: host, rpaths: rpaths)
            d.libraries.append((lib.name, lib.weak, c.first(where: onDisk)))
            if !d.libraryCheck, let h = hijack(lib.name, weak: lib.weak, candidates: c, exists: onDisk, writable: writable) { d.hijacks.append(h) }
        }
        return d
    }

    /// Every hijackable library anywhere in the app, for the Analyze verdict.
    nonisolated static func hijacks(in url: URL) -> [String] {
        Array(Set(tree(url).all.flatMap { details($0).hijacks })).sorted()
    }

    /// Apparency, Mother's Ruin Software's free inspector, when it's installed.
    static var apparency: URL? {
        ["/Applications/Apparency.app", NSHomeDirectory() + "/Applications/Apparency.app"]
            .first { FileManager.default.fileExists(atPath: $0) }.map { URL(fileURLWithPath: $0) }
    }

    /// Apps you can pick from: the Applications folders and one folder level inside them.
    nonisolated static func installedApps() -> [URL] {
        let fm = FileManager.default
        let roots = ["/Applications", NSHomeDirectory() + "/Applications", "/System/Applications"].map { URL(fileURLWithPath: $0) }
        var out: [URL] = []
        for root in roots {
            for item in (try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)) ?? [] {
                if item.pathExtension == "app" { out.append(item); continue }
                out += ((try? fm.contentsOfDirectory(at: item, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)) ?? [])
                    .filter { $0.pathExtension == "app" }
            }
        }
        return out.sorted { $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending }
    }
}
