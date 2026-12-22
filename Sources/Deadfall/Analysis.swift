import Foundation
import Security
import AppKit
import Vision

/// A report on one app, read on this Mac: who signed it, whether it was changed after signing, what it can do,
/// what it installed and where it came from. Only Gatekeeper (spctl) may ask Apple about it, as it does when you open an app.
enum Analysis {
    /// Who vouches for the code, cheapest check first.
    enum Signer: Equatable {
        case unsigned, broken(String), adhoc, apple, appStore, developerID(notarized: Bool), development, selfSigned(String)

        var label: String {
            switch self {
            case .unsigned: "Not signed"
            case .broken: "Signature broken"
            case .adhoc: "Signed ad-hoc, which names nobody"
            case .apple: "Apple"
            case .appStore: "Mac App Store"
            case .developerID(let checked): checked ? "Developer ID, checked by Apple" : "Developer ID, never checked by Apple"
            case .development: "A developer's test certificate"
            case .selfSigned(let name): "Self-signed as “\(name)”, a name anyone can make up"
            }
        }
        var valid: Bool { switch self { case .unsigned, .broken: false; default: true } }
    }

    struct Code {
        var signer = Signer.unsigned
        var team: String?
        var leaf: String?               // the signing certificate's name
        var signed: Date?
        var runtime = false             // hardened runtime: macOS's tamper protection for the running app
        var entitlements: [String: Any] = [:]
        var identifier: String?
        var cdhash: String?
        var chain: [String] = []        // certificate names, signer first
        var flags: UInt32 = 0
    }

    struct Helper: Identifiable {
        var id: String { plist }
        let label, plist, program: String
        let root: Bool
        let signer: Signer
        var team: String? = nil         // its program's developer
        let sha: String?
        let sameAsBundled: Bool?        // nil when the app carries no copy to compare with
    }

    enum Level { case good, warn, bad }

    struct Report {
        let app: URL
        var name = "", version = "", bundleID = ""
        var main = Code()
        var gatekeeper: (accepted: Bool, source: String?, origin: String?) = (false, nil, nil)
        var nested: [String] = []       // parts signed by someone else, or not at all
        var changed: [String] = []      // strong signs it was modified after its developer signed it
        var revoked = false             // Apple checked it once, Gatekeeper rejects it now
        var powers: [String] = []       // risky entitlements, in plain words
        var asks: [String] = []         // privacy prompts it can show
        var bundled: [String] = []      // helpers and login items it carries
        var helpers: [Helper] = []
        var origin = "No download record. Apps from the App Store, Setapp or an installer often have none."
        var hashes: [(label: String, path: String, sha: String)] = []
        var hijacks: [String] = []      // libraries another program could plant (Objective-See's DHS check)
        var headline = "", detail = ""
        var level = Level.warn
    }

    // MARK: Signatures

    nonisolated static func inspect(_ url: URL, deep: Bool = false) -> Code {
        var out = Code()
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return out }
        var cf: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation), &cf) == errSecSuccess,
              let d = cf as? [String: Any], d[kSecCodeInfoIdentifier as String] != nil else { return out }
        out.team = d[kSecCodeInfoTeamIdentifier as String] as? String
        out.signed = (d[kSecCodeInfoTimestamp as String] ?? d[kSecCodeInfoTime as String]) as? Date
        let flags = (d[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        out.runtime = flags & 0x10000 != 0
        out.entitlements = d[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        out.identifier = d[kSecCodeInfoIdentifier as String] as? String
        out.cdhash = (d[kSecCodeInfoUnique as String] as? Data)?.map { String(format: "%02x", $0) }.joined()
        out.flags = flags
        out.chain = (d[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []).map { SecCertificateCopySubjectSummary($0) as String? ?? "?" }
        out.leaf = out.chain.first
        var err: Unmanaged<CFError>?
        let checks = deep ? kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate : kSecCSDoNotValidateResources
        let status = SecStaticCodeCheckValidityWithErrors(code, SecCSFlags(rawValue: checks), nil, &err)
        if status == errSecCSUnsigned { return Code() }          // e.g. only its program was signed, by the linker
        if status != errSecSuccess {
            out.signer = .broken(reason(status, err?.takeRetainedValue()))
            return out
        }
        let generic = "anchor apple generic and certificate "
        out.signer = flags & 0x2 != 0 ? .adhoc
            : satisfies(code, "anchor apple") ? .apple
            : satisfies(code, generic + "leaf[field.1.2.840.113635.100.6.1.9] exists") ? .appStore
            : satisfies(code, generic + "1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists")
                ? .developerID(notarized: satisfies(code, "notarized"))
            : satisfies(code, "anchor apple generic") ? .development
            : .selfSigned(out.leaf ?? "unknown")
        return out
    }

    nonisolated static func reason(_ status: OSStatus, _ e: CFError?) -> String {
        let info = e.flatMap { CFErrorCopyUserInfo($0) as? [String: Any] } ?? [:]
        let file = [kSecCFErrorResourceAltered, kSecCFErrorResourceAdded, kSecCFErrorResourceMissing]
            .compactMap { (info[$0 as String] as? [Any])?.first }.first.map { ($0 as? URL)?.path ?? "\($0)" }
        return (SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)") + (file.map { ": \($0)" } ?? "")
    }

    /// "Objective-See, LLC" from "Developer ID Application: Objective-See, LLC (VBG97UB4TA)".
    nonisolated static func developer(_ c: Code) -> String {
        guard var name = c.leaf else { return c.team.map { "team \($0)" } ?? "an unknown developer" }
        if let colon = name.range(of: ": ") { name = String(name[colon.upperBound...]) }
        if let team = c.team, name.hasSuffix(" (\(team))") { name = String(name.dropLast(team.count + 3)) }
        return name
    }

    // MARK: Pieces with self-tests

    /// SMJobBless helper requirements that name no signer: any app using the helper's name may drive it.
    nonisolated static func weakHelpers(_ privileged: [String: String]) -> [String] {
        privileged.filter { weak($0.value) }.keys.sorted()
    }
    nonisolated static func weak(_ requirement: String) -> Bool {
        !requirement.contains("anchor apple") && !requirement.contains("certificate") && !requirement.contains("cdhash")
    }

    /// The SMAuthorizedClients requirements in a helper's embedded Info.plists: which apps it takes orders from.
    // Limit: reads every embedded plist instead of parsing Mach-O load commands; a patched helper keeps its old plist too, so any weak one counts.
    nonisolated static func authorizedClients(in data: Data) -> [String] {
        var out: [String] = [], from = data.startIndex
        let key = Data("<key>SMAuthorizedClients</key>".utf8), end = Data("</array>".utf8)
        while let k = data.range(of: key, in: from..<data.endIndex), let e = data.range(of: end, in: k.upperBound..<data.endIndex) {
            out += String(decoding: data[k.upperBound..<e.lowerBound], as: UTF8.self).components(separatedBy: "<string>").dropFirst()
                .compactMap { $0.components(separatedBy: "</string>").first }
            from = e.upperBound
        }
        return out
    }

    /// Whether a launchd job belongs to the app. Exact names only: "com.x.app" must not claim "com.x.app-setapp.helper".
    /// Never Deadfall's own helper, whatever an app claims.
    nonisolated static func owns(label: String, program: String, associated: [String], bundleID: String,
                                 privileged: [String], app: String) -> Bool {
        guard !label.hasPrefix("local.deadfall.") else { return false }
        return privileged.contains(label) || program == app || program.hasPrefix(app + "/")
            || (!bundleID.isEmpty && (label == bundleID || label.hasPrefix(bundleID + ".") || associated.contains(bundleID)))
    }

    /// com.apple.quarantine is "flags;hex unix time;agent;event UUID".
    nonisolated static func quarantine(_ s: String) -> (agent: String?, date: Date?, event: UUID?) {
        let f = s.split(separator: ";", omittingEmptySubsequences: false).map(String.init)
        let date = f.count > 1 ? UInt64(f[1], radix: 16).map { Date(timeIntervalSince1970: TimeInterval($0)) } : nil
        return (f.count > 2 && !f[2].isEmpty ? f[2] : nil, date, f.count > 3 ? UUID(uuidString: f[3]) : nil)
    }

    /// "Downloaded with Safari on 10 December 2026. From https://…", from a quarantine stamp, the Mac's own download
    /// records, and failing those the address the browser saved on the file.
    nonisolated static func origin(_ stamp: String, whereFrom: @autoclosure () -> String?) -> String {
        let q = quarantine(stamp)
        var agent = q.agent, date = q.date, source: String?
        if let event = q.event {
            let db = Paths.home.path + "/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
            let row = sh("/usr/bin/sqlite3", ["-readonly", "-separator", "\t", db,
                "SELECT LSQuarantineAgentName, LSQuarantineTimeStamp, LSQuarantineDataURLString, LSQuarantineOriginURLString FROM LSQuarantineEvent WHERE LSQuarantineEventIdentifier = '\(event.uuidString)' COLLATE NOCASE LIMIT 1"])
                .out.trimmingCharacters(in: .newlines).components(separatedBy: "\t")
            if row.count == 4 {
                if agent == nil, !row[0].isEmpty { agent = row[0] }
                if date == nil, let t = Double(row[1]) { date = Date(timeIntervalSince1970: t + 978_307_200) }
                source = [row[2], row[3]].first { !$0.isEmpty }
            }
        }
        if source == nil { source = whereFrom() }
        return (agent.map { "Downloaded with \($0)" } ?? "Downloaded")
            + (date.map { " on \($0.formatted(date: .long, time: .shortened))" } ?? "") + ". "
            + (source.map { "From \($0)." } ?? "Source no longer recorded.")
    }

    /// Team IDs named in code requirements inside these bytes.
    nonisolated static func teams(in data: Data) -> Set<String> {
        let needle = Data("certificate leaf[subject.OU] = ".utf8)
        var out = Set<String>(), from = data.startIndex
        while let r = data.range(of: needle, in: from..<data.endIndex) {
            var i = r.upperBound
            if i < data.endIndex, data[i] == UInt8(ascii: "\"") { i += 1 }
            let id = data[i..<min(i + 10, data.endIndex)]
            if id.count == 10, id.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }) { out.insert(String(decoding: id, as: UTF8.self)) }
            from = r.upperBound
        }
        return out
    }

    static let risky: [(key: String, phrase: String)] = [
        ("com.apple.security.cs.disable-library-validation", "Can load code from other developers"),
        ("com.apple.security.cs.allow-dyld-environment-variables", "Lets other programs slip code into it as it starts"),
        ("com.apple.security.cs.allow-unsigned-executable-memory", "Can run code nobody signed"),
        ("com.apple.security.cs.disable-executable-page-protection", "Switches off the memory protection for its own code"),
        ("com.apple.security.cs.debugger", "Can take control of other programs"),
        ("com.apple.security.get-task-allow", "Other programs can take control of it"),
        ("com.apple.security.automation.apple-events", "Can control other apps"),
        ("com.apple.security.device.camera", "Can use the camera"),
        ("com.apple.security.device.audio-input", "Can use the microphone"),
        ("com.apple.security.personal-information.addressbook", "Can read your contacts"),
        ("com.apple.security.personal-information.calendars", "Can read your calendars"),
        ("com.apple.security.personal-information.location", "Can see where you are"),
        ("com.apple.security.personal-information.photos-library", "Can read your photos"),
    ]
    static let promptNames = ["AppleEvents": "Control other apps", "SystemAdministration": "Administrator rights",
                              "RemovableVolumes": "USB drives", "NetworkVolumes": "Network drives", "AudioCapture": "Sound from other apps"]

    // MARK: The report

    nonisolated static func report(_ app: URL) -> Report {
        var r = Report(app: app)
        let fm = FileManager.default, contents = app.appending(path: "Contents")
        let info = NSDictionary(contentsOf: contents.appending(path: "Info.plist")) as? [String: Any] ?? [:]
        r.name = app.deletingPathExtension().lastPathComponent
        r.bundleID = info["CFBundleIdentifier"] as? String ?? ""
        r.version = info["CFBundleShortVersionString"] as? String ?? ""
        let mainExe = (info["CFBundleExecutable"] as? String).map { contents.appending(path: "MacOS/" + $0) } ?? app
        r.main = inspect(app, deep: true)
        let m = r.main

        r.gatekeeper = gatekeeper(app)

        // Parts inside: each must come from the app's own team, or from Apple. An unsigned app vouches for nothing inside it.
        var unsignedParts: [String] = [], foreignParts: [String: [String]] = [:]
        for dir in ["Frameworks", "PlugIns", "XPCServices", "Helpers", "MacOS", "Library/LaunchServices", "Library/LoginItems",
                    "Library/LaunchDaemons", "Library/LaunchAgents"] {
            for item in (try? fm.contentsOfDirectory(at: contents.appending(path: dir), includingPropertiesForKeys: nil)) ?? []
            where item.path != mainExe.path {
                let part = item.lastPathComponent
                if dir.hasPrefix("Library/") {
                    let kind = ["Library/LaunchServices": "Administrator helper", "Library/LoginItems": "Opens at login",
                                "Library/LaunchDaemons": "Background service", "Library/LaunchAgents": "Background agent"][dir] ?? dir
                    r.bundled.append("\(kind): \(part)")
                }
                let isDir = (try? item.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
                guard isDir ? Bundle(url: item)?.executableURL != nil : machO(item.path) else { continue }
                guard m.signer.valid else { continue }
                let c = inspect(item)
                if c.signer == .unsigned { unsignedParts.append(part) }
                else if c.signer != .apple && c.team != m.team {
                    foreignParts[c.team.map { "team \($0)" } ?? c.leaf.map { "“\($0)”" } ?? "nobody verifiable", default: []].append(part)
                }
            }
        }
        func few(_ p: [String]) -> String { p.count <= 3 ? p.joined(separator: ", ") : p.prefix(2).joined(separator: ", ") + " and \(p.count - 2) more" }
        if !unsignedParts.isEmpty { r.nested.append("\(few(unsignedParts)) \(unsignedParts.count == 1 ? "isn't" : "aren't") signed.") }
        for (by, parts) in foreignParts.sorted(by: { $0.key < $1.key }) {
            r.nested.append("\(few(parts)) \(parts.count == 1 ? "is" : "are") signed by \(by), not by the app's developer.")
            r.changed.append("Parts inside it were signed by someone else (\(by)): \(few(parts)).")
        }

        // Was it changed after its developer signed it? Strong signs only.
        let privileged = info["SMPrivilegedExecutables"] as? [String: String] ?? [:]
        let stapled = (try? Data(contentsOf: contents.appending(path: "CodeResources")))?.prefix(4) == Data("s8ch".utf8)
        let frameworks = ((try? fm.contentsOfDirectory(atPath: contents.appending(path: "Frameworks").path)) ?? []).joined(separator: " ")
        let commercial = [(stapled, "Apple's notarization ticket"), (info["SUPublicEDKey"] != nil, "a key for signed updates"),
                          (!privileged.isEmpty, "an administrator helper"), (frameworks.contains("Paddle"), "Paddle licensing"),
                          (frameworks.contains("Setapp"), "Setapp's framework")].filter(\.0).map(\.1)
        let selfMade: String? = switch m.signer {
        case .selfSigned(let name): "“\(name)”"
        case .adhoc: "nobody in particular"
        default: nil
        }
        if let selfMade, !commercial.isEmpty {
            r.changed.insert("It's signed by \(selfMade) instead of a registered developer, yet it carries parts only a commercial release has: \(commercial.joined(separator: ", ")).", at: 0)
        }
        let helpers = ((try? fm.contentsOfDirectory(at: contents.appending(path: "Library/LaunchServices"), includingPropertiesForKeys: nil)) ?? [])
            .compactMap { try? Data(contentsOf: $0, options: .mappedIfSafe) }
        // Leftovers like these are common in apps Gatekeeper approves (Tor Browser names Mozilla's team), so only a rejected app counts.
        let approved = r.gatekeeper.accepted
        let foreign = helpers.reduce(privileged.values.reduce(into: Set<String>()) { $0.formUnion(teams(in: Data($1.utf8))) }) { $0.union(teams(in: $1)) }
            .subtracting([m.team ?? ""]).sorted()
        if !foreign.isEmpty && !approved {
            r.changed.append("Its own files name developer team \(foreign.joined(separator: ", ")), but this copy is signed by \(m.team.map { "team \($0)" } ?? "no team").")
        }
        if stapled && !approved && m.signer.valid {
            if r.gatekeeper.origin?.hasPrefix("Developer ID Application") == true { r.revoked = true }
            else { r.changed.append("It carries Apple's ticket for the developer's original build, but Gatekeeper rejects this copy: it was signed again after Apple checked it.") }
        }
        if stapled && !m.runtime && m.signer.valid {
            r.changed.append("Apple only checks apps with tamper protection switched on, and this copy has it off, so it isn't the build Apple checked.")
        }
        var loose: [String] = []
        if !weakHelpers(privileged).isEmpty { loose.append("It would install an impostor in place of its administrator helper: the check names no signer.") }
        if helpers.flatMap(authorizedClients).contains(where: weak) { loose.append("Its administrator helper will take orders from any app that uses its name.") }

        // What it can do and what it asks for. Genuine apps ship loose helper checks too (Google Chrome does); then it's a weakness, not a sign.
        if approved { r.powers += loose } else { r.changed += loose }
        if m.signer != .apple {
            r.powers += risky.filter { m.entitlements[$0.key] as? Bool == true }.map(\.phrase)
            // Its own groups start with its team, or with the older app ID prefix some apps still carry. Apple reviewed App Store apps' groups.
            let own = [m.team, (m.entitlements["com.apple.application-identifier"] as? String)?.split(separator: ".").first.map(String.init)].compactMap { $0 }
            let groups = (m.entitlements["keychain-access-groups"] as? [String] ?? [])
                .filter { g in g != "com.apple.token" && !own.contains { g.hasPrefix($0 + ".") } }
            if !groups.isEmpty && m.signer != .appStore { r.powers.append("Can read passwords other apps keep in the keychain (\(groups.joined(separator: ", ")))") }
        }
        r.asks = info.compactMap { k, v -> String? in
            guard k.hasPrefix("NS"), k.hasSuffix("UsageDescription"), let why = v as? String else { return nil }
            let key = String(k.dropFirst(2).dropLast(16))
            let name = promptNames[key] ?? key.reduce("") { $0 + ($1.isUppercase && !$0.isEmpty ? " " + $1.lowercased() : String($1)) }
            return "\(name): “\(why)”"
        }.sorted()

        // What it installed: launchd jobs that point at it or carry its name.
        let jobs = [("/Library/LaunchDaemons", true), ("/Library/LaunchAgents", false), (Paths.home.path + "/Library/LaunchAgents", false)]
        for (dir, root) in jobs {
            for file in ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted() where file.hasSuffix(".plist") {
                let plist = dir + "/" + file
                guard let d = NSDictionary(contentsOfFile: plist) as? [String: Any] else { continue }
                let label = d["Label"] as? String ?? file
                let program = d["Program"] as? String ?? (d["ProgramArguments"] as? [String])?.first ?? ""
                let associated = d["AssociatedBundleIdentifiers"] as? [String] ?? [d["AssociatedBundleIdentifiers"] as? String].compactMap { $0 }
                guard owns(label: label, program: program, associated: associated, bundleID: r.bundleID,
                           privileged: Array(privileged.keys), app: app.path) else { continue }
                let exists = !program.isEmpty && fm.fileExists(atPath: program)
                let sha = exists ? sha256(of: URL(fileURLWithPath: program)) : nil
                let copy = contents.appending(path: "Library/LaunchServices/" + label)
                let code = exists ? inspect(URL(fileURLWithPath: program)) : Code()
                r.helpers.append(Helper(label: label, plist: plist, program: program, root: root,
                                        signer: code.signer, team: code.team, sha: sha,
                                        sameAsBundled: fm.fileExists(atPath: copy.path) ? sha != nil && sha == sha256(of: copy) : nil))
            }
        }

        // Where it came from.
        if let q = xattr(app.path, "com.apple.quarantine") {
            r.origin = origin(String(decoding: q, as: UTF8.self), whereFrom: xattr(app.path, "com.apple.metadata:kMDItemWhereFroms")
                .flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String] }?.first)
        }

        r.hijacks = Inspector.hijacks(in: app)

        // Fingerprints worth looking up.
        if let sha = sha256(of: mainExe) { r.hashes.append(("Main program", mainExe.path, sha)) }
        for h in r.helpers { if let sha = h.sha, !r.hashes.contains(where: { $0.sha == sha }) { r.hashes.append((h.label, h.program, sha)) } }

        // The verdict.
        let who = developer(m)
        if !r.changed.isEmpty {
            (r.headline, r.detail, r.level) = ("This is a modified copy of \(r.name).", "Someone changed it after its developer signed it. The signs are below.", .bad)
        } else if r.revoked {
            (r.headline, r.detail, r.level) = ("Apple withdrew its approval of \(r.name).",
                "It's signed by \(who) and Apple once checked it, but Gatekeeper rejects it now. Apple does that when it finds malware or a stolen certificate.", .bad)
        } else {
            switch m.signer {
            case .broken(let why): (r.headline, r.detail, r.level) = ("\(r.name)'s files don't match its signature.", "Something changed it after it was signed (\(why)).", .bad)
            case .unsigned: (r.headline, r.detail, r.level) = ("Nobody verifiable signed this app.", "It carries no signature, so there's no telling who made it or whether it was changed.", .warn)
            case .adhoc: (r.headline, r.detail, r.level) = ("Nobody verifiable signed this app.", "Its signature names no developer, so there's no telling who made it.", .warn)
            case .selfSigned(let name): (r.headline, r.detail, r.level) = ("Nobody verifiable signed this app.", "It's signed as “\(name)”, a name anyone can make up.", .warn)
            case .apple: (r.headline, r.detail, r.level) = ("Made by Apple.", "It's part of macOS or one of Apple's apps.", .good)
            case .appStore: (r.headline, r.detail, r.level) = ("From the Mac App Store.", "Apple reviewed it and signed it for \(who).", .good)
            case .developerID(true): (r.headline, r.detail, r.level) = ("Signed by \(who) and checked by Apple.", "Apple scanned this exact build for malware before it was shared.", .good)
            case .developerID(false): (r.headline, r.detail, r.level) = ("Signed by \(who), but Apple never checked it.", "The developer is registered with Apple, but this build wasn't sent to Apple's malware check.", .warn)
            case .development: (r.headline, r.detail, r.level) = ("Signed with a developer's test certificate.", "Builds like this are for testing, not for sharing, and Apple never checked it.", .warn)
            }
        }
        if r.level == .good, !r.nested.isEmpty || !r.gatekeeper.accepted { r.level = .warn }
        return r
    }

    /// Gatekeeper prints its verdict on stderr. A bare program isn't an app, so it's judged as a signed file.
    nonisolated static func gatekeeper(_ url: URL) -> (accepted: Bool, source: String?, origin: String?) {
        let gk = sh("/usr/sbin/spctl", url.pathExtension == "app" ? ["-a", "-vv", "-t", "exec", url.path]
                                                                  : ["-a", "-vv", "-t", "open", "--context", "context:primary-signature", url.path])
        func field(_ k: String) -> String? {
            gk.err.split(separator: "\n").first { $0.hasPrefix(k) }.map { String($0.dropFirst(k.count)) }
        }
        return (gk.ok, field("source="), field("origin="))
    }

    nonisolated static func machO(_ path: String, follow: Bool = true) -> Bool {
        guard let b = plainBytes(path, max: 4, follow: follow), b.count == 4 else { return false }
        return [[0xCF, 0xFA, 0xED, 0xFE], [0xCE, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE], [0xCA, 0xFE, 0xBA, 0xBF]].contains(Array(b))
    }

    /// At most `max` bytes of a plain file. Never waits on a pipe or reads a device such as /dev/zero, which a disk image
    /// can hold under any name; `follow: false` won't go through a link either.
    nonisolated static func plainBytes(_ path: String, max: Int, follow: Bool = true) -> Data? {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW))
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        var buf = [UInt8](repeating: 0, count: max)
        let n = read(fd, &buf, max)
        return n >= 0 ? Data(buf.prefix(n)) : nil
    }

    nonisolated static func xattr(_ path: String, _ name: String) -> Data? {
        let size = getxattr(path, name, nil, 0, 0, 0)
        guard size > 0 else { return nil }
        var data = Data(count: size)
        let n = data.withUnsafeMutableBytes { getxattr(path, name, $0.baseAddress, size, 0, 0) }
        return n > 0 ? data.prefix(n) : nil
    }
}

// MARK: - Disk images, checked as they mount

extension Analysis {
    struct Volume {
        let name: String
        let path: String
        var apps: [URL] = []
        var problems: [String] = []
    }

    /// The disk image mounted at a path, from `hdiutil info -plist`: its file, or nil when it's a real disk.
    /// Sparse images are mostly network Time Machine backups and disks people make for themselves, so one is checked
    /// only when it was downloaded: macOS marks those, whatever their format.
    nonisolated static func diskImage(mountedAt path: String, info: Data,
                                      downloaded: (String) -> Bool = { getxattr($0, "com.apple.quarantine", nil, 0, 0, 0) >= 0 }) -> String? {
        let plist = (try? PropertyListSerialization.propertyList(from: info, format: nil)) as? [String: Any]
        for image in plist?["images"] as? [[String: Any]] ?? []
        where (image["system-entities"] as? [[String: Any]] ?? []).contains(where: { $0["mount-point"] as? String == path }) {
            let file = image["image-path"] as? String ?? ""
            return ["sparsebundle", "sparseimage", "backupbundle"].contains((file as NSString).pathExtension.lowercased()) && !downloaded(file) ? nil : file
        }
        return nil
    }

    /// An instruction for getting something past Gatekeeper, finishing "It tells you to …", or nil. "Drag to Applications" is fine.
    nonisolated static func trick(in text: String) -> String? {
        let t = text.lowercased().replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
        func has(_ p: String) -> Bool { t.range(of: p, options: .regularExpression) != nil }
        if has(#"(drag|drop|paste|copy)[^.]{0,80}terminal|terminal[^.]{0,80}(drag|drop|paste)"#) { return "open Terminal and drag or paste something into it." }
        if has(#"(right|control|ctrl|two[- ]finger)[- ]?click[^.]{0,60}\bopen\b"#) { return "right-click and choose Open, which skips Gatekeeper's check." }
        if has(#"open anyway"#) { return "press Open Anyway in System Settings, which skips Gatekeeper's check." }
        if has(#"\bxattr\b|com\.apple\.quarantine"#) { return "remove macOS's download mark with xattr." }
        return nil
    }

    /// Text in a picture, read on this Mac: disk images often show their instructions as the window's background.
    nonisolated static func text(in image: URL) -> String {
        let request = VNRecognizeTextRequest()
        try? VNImageRequestHandler(url: image).perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
    }

    /// Checks what a disk image offers at its top two levels: apps and installers Apple never checked, scripts and bare
    /// programs, instructions to get past Gatekeeper, and anything Deadfall's scan finds.
    nonisolated static func check(volume: URL) async -> Volume {
        let fm = FileManager.default
        var v = Volume(name: volume.lastPathComponent, path: volume.path)
        let top = (try? fm.contentsOfDirectory(at: volume, includingPropertiesForKeys: nil)) ?? []
        let bundles: Set<String> = ["app", "pkg", "mpkg", "bundle", "framework", "plugin", "kext"]
        let items = top + top.filter { $0.hasDirectoryPath && !bundles.contains($0.pathExtension.lowercased())
                            && (!$0.lastPathComponent.hasPrefix(".") || $0.lastPathComponent == ".background") }
            .flatMap { (try? fm.contentsOfDirectory(at: $0, includingPropertiesForKeys: nil)) ?? [] }
        for url in items {
            let name = url.lastPathComponent, ext = url.pathExtension.lowercased()
            // Only files and folders of its own: a link can point anywhere on this Mac, and a pipe or device never ends.
            var st = stat()
            guard lstat(url.path, &st) == 0, [S_IFREG, S_IFDIR].contains(st.st_mode & S_IFMT) else { continue }
            if ext == "app" {
                v.apps.append(url)
                switch inspect(url).signer {
                case .apple, .appStore, .developerID(notarized: true):
                    if !sh("/usr/sbin/spctl", ["-a", "-t", "exec", url.path]).ok { v.problems.append("Gatekeeper won't open \(name).") }
                case let s: v.problems.append("\(name): \(s.label).")
                }
            } else if ext == "pkg" || ext == "mpkg" {
                if !sh("/usr/sbin/spctl", ["-a", "-t", "install", url.path]).ok { v.problems.append("\(name) is an installer Apple never checked.") }
            } else if ext == "command" || ext == "tool" {
                v.problems.append("\(name) is a script for Terminal. Apps don't need one to install.")
            } else if !url.hasDirectoryPath, fm.isExecutableFile(atPath: url.path), !name.hasPrefix(".") {
                if machO(url.path, follow: false) {
                    if !signature(of: url).trusted { v.problems.append("\(name) is a program that names no developer.") }
                } else if plainBytes(url.path, max: 2, follow: false) == Data("#!".utf8) {
                    v.problems.append("\(name) is a script for Terminal. Apps don't need one to install.")
                }
            }
            if v.problems.contains(where: { $0.hasPrefix("It tells you to ") }) { continue }
            // Instructions, in a text file or in the background picture.
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            var words = ""
            if ["txt", "md", "rtf", ""].contains(ext), !url.hasDirectoryPath, size < 256_000 {
                // Read as RTF and nothing else: left to guess, AppKit would open HTML too, which can load from the web.
                let bytes = plainBytes(url.path, max: 256_000, follow: false) ?? Data()
                words = ext == "rtf" ? (try? NSAttributedString(data: bytes, options: [.documentType: NSAttributedString.DocumentType.rtf], documentAttributes: nil).string) ?? ""
                                     : String(decoding: bytes, as: UTF8.self)
            } else if url.deletingLastPathComponent().lastPathComponent == ".background", ["png", "jpg", "jpeg", "tiff", "tif"].contains(ext), size < 8_000_000 {
                words = text(in: url)
            }
            if let t = trick(in: words) { v.problems.append("It tells you to " + t) }
        }
        let found = await Engine.scan([volume], deepApps: true, clamAV: false, cancel: Engine.Cancel()) { _ in }.findings
        v.problems += found.map { "\($0.fileName): \($0.name)." }
        return v
    }
}

// MARK: - The Analyze page's state, kept here so leaving the page doesn't lose it

@Observable @MainActor
final class Analyzer {
    var report: Analysis.Report?
    var findings: [Finding]?            // nil while Deadfall's scan runs
    var coverage: ScanCoverage?         // what that scan couldn't check
    var step: String?                   // what the VirusTotal upload is doing now
    var held = false                    // waiting for VirusTotal's 4-a-minute limit
    var problem: String?
    var tooBig = false
    var sent: (sha: String, id: String)?
    var detections: VirusTotal.Report?
    var behaviour: VirusTotal.Behaviour?
    var behaviourNote: String?
    var stillWorking = false
    /// The last disk image opened, as checked when it mounted.
    var volume: Analysis.Volume?
    let usb = USBScanner()
    @ObservationIgnored private var mounts: NSObjectProtocol?
    @ObservationIgnored private var unmounts: NSObjectProtocol?
    private var tasks: [Task<Void, Never>] = []
    private var cancel = Engine.Cancel()

    func run(_ app: URL?) {
        tasks.forEach { $0.cancel() }; cancel.set(); cancel = Engine.Cancel()
        (report, findings, step, held, problem, tooBig, sent, detections, behaviour, behaviourNote, stillWorking) =
            (nil, nil, nil, false, nil, false, nil, nil, nil, nil, false)
        guard let app else { return }
        let stop = cancel
        tasks = [
            Task { let r = await Task.detached { Analysis.report(app) }.value; if !Task.isCancelled { report = r } },
            Task {
                let (f, stats) = await Engine.scan([app], deepApps: true, clamAV: false, cancel: stop) { _ in }
                if !Task.isCancelled { coverage = stats.coverage; findings = f; Telemetry.shared.found(f) }
            },
        ]
    }

    /// Zips the app, uploads it, waits for VirusTotal's scan, then fetches the verdicts and the sandbox report.
    func send() {
        guard let app = report?.app else { return }
        (problem, tooBig, step) = (nil, false, "Zipping the app…")
        tasks.append(Task {
            let folder = FileManager.default.temporaryDirectory.appending(path: "deadfall-\(UUID().uuidString)")
            let zip = folder.appending(path: app.deletingPathExtension().lastPathComponent + ".zip")
            let sha = await Task.detached { () -> String? in
                try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
                return sh("/usr/bin/ditto", ["-c", "-k", "--sequesterRsrc", "--keepParent", app.path, zip.path]).ok ? sha256(of: zip) : nil
            }.value
            defer { try? FileManager.default.removeItem(at: folder) }
            guard let sha else { (problem, step) = ("Couldn't zip the app.", nil); return }
            do {
                step = "Sending it to VirusTotal…"
                let id = try await VirusTotal.upload(zip) { self.held = $0 }
                try? FileManager.default.removeItem(at: folder)
                sent = (sha, id)
            } catch {
                if Task.isCancelled { return }                  // another app is on the page now
                (problem, step) = (error.localizedDescription, nil)
                tooBig = (error as? VirusTotal.Failure) == .tooBig
                return
            }
            await follow()
        })
    }

    /// Waits for the scan to finish (up to ten minutes), then reads what VirusTotal found. "Check again" runs it again.
    func follow() async {
        guard let sent else { return }
        (stillWorking, problem) = (false, nil)
        let wait: @MainActor (Bool) -> Void = { self.held = $0 }
        do {
            step = "VirusTotal is scanning it. This takes a few minutes…"
            guard try await VirusTotal.waitForAnalysis(sent.id, waiting: wait) else { (stillWorking, step) = (true, nil); return }
            step = "Reading the results…"
            detections = try await VirusTotal.lookup(sent.sha, refresh: true, waiting: wait)     // replaces the cached "never seen"
            behaviour = try await VirusTotal.behaviour(sent.sha, waiting: wait)
            behaviourNote = behaviour == nil ? "No sandbox report yet. VirusTotal runs apps in its sandbox when it can, which can take a while longer." : nil
        } catch VirusTotal.Failure.forbidden {
            behaviourNote = "VirusTotal shares sandbox reports with premium keys only. Open the report on the website."
        } catch {
            if Task.isCancelled { return }
            problem = error.localizedDescription
        }
        step = nil
    }

    func checkAgain() { tasks.append(Task { await follow() }) }

    /// Check disk images and independently offer local USB mounts to the opt-in scanner.
    func watchMounts() {
        mounts = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didMountNotification, object: nil, queue: .main) { [weak self] n in
            guard let url = n.userInfo?[NSWorkspace.volumeURLUserInfoKey] as? URL else { return }
            Task { @MainActor in await self?.checkMount(url) }
            Task { @MainActor in await self?.usb.mounted(url) }
        }
        unmounts = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didUnmountNotification, object: nil, queue: .main) { [weak self] n in
            guard let url = n.userInfo?[NSWorkspace.volumeURLUserInfoKey] as? URL else { return }
            Task { @MainActor in
                self?.usb.unmounted(url)
                if self?.volume?.path == url.path { self?.volume = nil }      // ejected: nothing on it to warn about now
            }
        }
    }

    func checkMount(_ url: URL) async {
        // Downloaded images open under /Volumes; simulator runtimes and other system images mount elsewhere.
        guard url.path.hasPrefix("/Volumes/") else { return }
        let v = await Task.detached { () -> Analysis.Volume? in
            guard Analysis.diskImage(mountedAt: url.path, info: Data(sh("/usr/bin/hdiutil", ["info", "-plist"]).out.utf8)) != nil else { return nil }
            return await Analysis.check(volume: url)
        }.value
        guard let v, FileManager.default.fileExists(atPath: v.path) else { return }      // or ejected while it was checked
        volume = v
        if !v.problems.isEmpty {
            notify("Check “\(v.name)” before you open anything on it", v.problems.prefix(2).joined(separator: " ") + " Click to see what Deadfall found.",
                   info: ["mount": v.path])
        }
    }
}
