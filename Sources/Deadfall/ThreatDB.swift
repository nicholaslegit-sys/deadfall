import Foundation
import Observation

/// The local threat database: YARA rule sets on disk plus the hash table in Store,
/// refreshed from Apple XProtect, YARA-Forge, MalwareBazaar, ThreatFox and ClamAV. Beside it, what's known about who
/// attacks Macs and how (Intel), from MITRE ATT&CK and CISA.
@Observable @MainActor
final class ThreatDB {
    struct Source: Identifiable {
        let id: String
        var title: String
        var detail: String
        var count: Int
        var version: String
        var missing: String?        // what the user needs to provide or install
    }

    var sources: [Source] = []
    var attack: Intel.Attack?
    var exploited: Intel.Exploited?
    var updating = false
    var log: [String] = []
    var lastUpdated: Date? { Store.shared.meta("lastUpdate").flatMap(Double.init).map { Date(timeIntervalSince1970: $0) } }

    var totalSignatures: Int { sources.reduce(0) { $0 + $1.count } }

    init() {
        Self.installHeuristics()
        refresh()
        if !FileManager.default.fileExists(atPath: Paths.rules.appending(path: "apple.yar").path) {
            Task { await updateAll() }
        }
    }

    // MARK: Rule files

    nonisolated static func ruleFiles() -> [(namespace: String, path: String)] {
        let fm = FileManager.default
        var out: [(String, String)] = []
        for (ns, file) in [("apple", "apple.yar"), ("community", "community.yar"), ("deadfall", "deadfall.yar")] {
            let p = Paths.rules.appending(path: file).path
            if fm.fileExists(atPath: p) { out.append((ns, p)) }
        }
        let custom = Paths.rules.appending(path: "custom")
        for f in (try? fm.contentsOfDirectory(atPath: custom.path)) ?? [] where f.hasSuffix(".yar") || f.hasSuffix(".yara") {
            out.append(("custom", custom.appending(path: f).path))
        }
        return out
    }

    nonisolated static func countRules(_ path: String) -> Int {
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return 0 }
        return text.split(separator: "\n").filter {
            let t = $0.drop { $0 == " " || $0 == "\t" }
            return t.hasPrefix("rule ") || t.hasPrefix("private rule ") || t.hasPrefix("global rule ")
        }.count
    }

    nonisolated static func compiles(_ path: String) -> Bool { sh(Paths.yara, ["-w", path, "/dev/null"]).ok }

    nonisolated static func installHeuristics() {
        try? FileManager.default.createDirectory(at: Paths.rules.appending(path: "custom"), withIntermediateDirectories: true)
        let dest = Paths.rules.appending(path: "deadfall.yar")
        if (try? String(contentsOf: dest, encoding: .utf8)) != heuristicRules {     // rewriting would force a full rule rescan
            try? heuristicRules.write(to: dest, atomically: true, encoding: .utf8)
        }
    }

    struct Compiled { let args: [String]; let version: Int }

    /// All rule sets compiled into one file, rebuilt only when a source file changes. Loading it takes
    /// milliseconds; parsing the sources took about a second per scan. `version` goes up on every rebuild,
    /// and a file cleared at an older version gets one more rule scan.
    nonisolated static func compiledRules() -> Compiled? {
        let files = ruleFiles()
        guard !files.isEmpty, FileManager.default.isExecutableFile(atPath: Paths.yara) else { return nil }
        let sources = files.map { "\($0.namespace):\($0.path)" }
        let stamp = { (p: String) in (try? FileManager.default.attributesOfItem(atPath: p)[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0 }
        let key = files.map { "\($0.namespace):\($0.path)@\(stamp($0.path))" }.joined(separator: "|")
        let yarc = Paths.rules.appending(path: "all.yarc").path
        let store = Store.shared
        if store.meta("rules.key") != key || !FileManager.default.fileExists(atPath: yarc) {
            let tmp = yarc + "." + UUID().uuidString
            if sh(Paths.yarac, ["-w"] + sources + [tmp]).ok { rename(tmp, yarc) }
            else { try? FileManager.default.removeItem(atPath: tmp); try? FileManager.default.removeItem(atPath: yarc) }
            store.setMeta("rules.key", key)
            store.setMeta("rules.version", String((Int(store.meta("rules.version") ?? "") ?? 0) + 1))
        }
        let version = Int(store.meta("rules.version") ?? "") ?? 1
        return FileManager.default.fileExists(atPath: yarc) ? Compiled(args: ["-C", yarc], version: version) : Compiled(args: sources, version: version)
    }

    // MARK: Status

    func refresh() {
        let hashes = Store.shared.hashCounts()
        let rule = { (file: String) in Self.countRules(Paths.rules.appending(path: file).path) }
        let custom = Self.ruleFiles().filter { $0.namespace == "custom" }.reduce(0) { $0 + Self.countRules($1.path) }
        let hasYara = FileManager.default.isExecutableFile(atPath: Paths.yara)
        let hasClam = FileManager.default.isExecutableFile(atPath: Paths.clamscan)
        let meta = Store.shared.meta
        sources = [
            Source(id: "apple", title: "Apple XProtect rules", detail: "Apple's own macOS malware definitions, copied from the system.",
                   count: rule("apple.yar"), version: meta("apple.version") ?? "", missing: hasYara ? nil : "brew install yara"),
            Source(id: "community", title: "YARA-Forge community rules", detail: "Curated, low false-positive rules from public threat research.",
                   count: rule("community.yar"), version: meta("community.version") ?? "", missing: hasYara ? nil : "brew install yara"),
            Source(id: "deadfall", title: "Deadfall behavior rules", detail: "Patterns of macOS infostealers: fake password prompts, wallet sweeps, keychain grabs.",
                   count: rule("deadfall.yar"), version: "built in", missing: hasYara ? nil : "brew install yara"),
            Source(id: "bazaar", title: "abuse.ch malware hashes", detail: "Fingerprints of real malware samples from MalwareBazaar, with macOS families pulled in full, and the past week's from ThreatFox.",
                   count: hashes["MalwareBazaar", default: 0] + hashes["ThreatFox", default: 0], version: meta("bazaar.updated") ?? "",
                   missing: Secrets.get("malwarebazaar") == nil ? "Add a free abuse.ch Auth-Key" : nil),
            Source(id: "clamav", title: "ClamAV signatures", detail: "Broad open-source coverage, strongest on Windows and document malware.",
                   count: Int(meta("clam.count") ?? "") ?? 0, version: meta("clam.version") ?? "", missing: hasClam ? nil : "brew install clamav"),
            Source(id: "yours", title: "Your rules and hashes", detail: "Anything you add yourself.",
                   count: custom + hashes["You", default: 0], version: ""),
        ]
        attack = Intel.load("attack.json")
        exploited = Intel.load("exploited.json")
    }

    func updateAll() async {
        guard !updating else { return }
        updating = true
        log = []
        await step("Apple XProtect") { try await Self.updateApple() }
        await step("YARA-Forge") { try await Self.updateCommunity() }
        if let key = Secrets.get("malwarebazaar") {
            await step("MalwareBazaar") { try await Self.updateBazaar(key: key) }
            await step("ThreatFox") { try await Self.updateThreatFox(key: key) }
        }
        await step("MITRE ATT&CK") { try await Intel.updateAttack() }
        await step("CISA exploited bugs") { try await Intel.updateExploited() }
        if FileManager.default.isExecutableFile(atPath: Paths.freshclam) {
            await step("ClamAV") { try await Self.updateClam() }
        }
        Store.shared.setMeta("lastUpdate", String(Date().timeIntervalSince1970))
        refresh()
        updating = false
    }

    private func step(_ name: String, _ work: @escaping () async throws -> String) async {
        log.append("\(name): updating")
        let i = log.count - 1
        do { log[i] = "\(name): " + (try await work()) } catch { log[i] = "\(name): \(error.localizedDescription)" }
    }

    // MARK: Sources

    struct UpdateError: LocalizedError {
        let errorDescription: String?
        init(_ s: String) { errorDescription = s }
    }

    nonisolated static func install(_ candidate: URL, as name: String) throws {
        guard compiles(candidate.path) else { throw UpdateError("rules failed to compile, kept the previous set") }
        let dest = Paths.rules.appending(path: name)
        if FileManager.default.contentsEqual(atPath: candidate.path, andPath: dest.path) { return }   // unchanged: keep verdicts
        try Data(contentsOf: candidate).write(to: dest, options: .atomic)
    }

    nonisolated static func updateApple() async throws -> String {
        let src = URL(fileURLWithPath: Paths.xprotect + "/Contents/Resources/XProtect.yara")
        try install(src, as: "apple.yar")
        let info = NSDictionary(contentsOfFile: Paths.xprotect + "/Contents/Info.plist")
        let version = info?["CFBundleShortVersionString"] as? String ?? "?"
        Store.shared.setMeta("apple.version", version)
        return "version \(version), \(countRules(Paths.rules.appending(path: "apple.yar").path)) rules"
    }

    nonisolated static func updateCommunity() async throws -> String {
        let api = URL(string: "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest")!
        let (data, metadata) = try await URLSession.shared.data(from: api)
        guard (metadata as? HTTPURLResponse)?.statusCode == 200, let rel = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let tag = rel["tag_name"] as? String,
              let asset = (rel["assets"] as? [[String: Any]])?.first(where: { ($0["name"] as? String) == "yara-forge-rules-core.zip" }),
              let expected = asset["digest"] as? String,
              let link = (asset["browser_download_url"] as? String).flatMap(URL.init(string:)),
              link.scheme == "https", link.host == "github.com", link.user == nil, link.password == nil, link.port == nil,
              link.path.hasPrefix("/YARAHQ/yara-forge/releases/download/")
        else { throw UpdateError("couldn't read the latest YARA-Forge release") }
        let local = Paths.rules.appending(path: "community.yar")
        if Store.shared.meta("community.version") == tag, Store.shared.meta("community.archive") == expected,
           let recorded = Store.shared.meta("community.hash"), sha256(of: local) == recorded {
            return "already current (\(tag))"
        }
        let (zip, reply) = try await URLSession.shared.download(from: link)
        let dir = FileManager.default.temporaryDirectory.appending(path: "deadfall-forge-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir); try? FileManager.default.removeItem(at: zip) }
        guard (reply as? HTTPURLResponse)?.statusCode == 200, reply.url?.scheme == "https",
              let digest = sha256(of: zip), ChangeReview.acceptsRuleAsset(link, digest: expected, actual: digest) else {
            throw UpdateError("YARA-Forge archive verification failed. Kept the last rules.")
        }
        guard sh("/usr/bin/ditto", ["-x", "-k", zip.path, dir.path]).ok,
              let yar = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil)?
                .compactMap({ $0 as? URL }).first(where: { $0.pathExtension == "yar" })
        else { throw UpdateError("the download didn't contain a rule file") }
        guard yar.resolvingSymlinksInPath().path.hasPrefix(dir.resolvingSymlinksInPath().path + "/"),
              let hash = sha256(of: yar) else { throw UpdateError("couldn't verify the extracted rules") }
        try install(yar, as: "community.yar")
        Store.shared.setMeta("community.hash", hash)
        Store.shared.setMeta("community.archive", expected)
        Store.shared.setMeta("community.version", tag)
        return "release \(tag), \(countRules(Paths.rules.appending(path: "community.yar").path)) rules"
    }

    /// macOS malware families tracked on MalwareBazaar. Unknown tags are skipped.
    nonisolated static let macFamilies = ["AMOS", "AtomicStealer", "Atomic", "PoseidonStealer", "Banshee", "BansheeStealer",
                                          "Cuckoo", "CuckooStealer", "MacSync", "Odyssey", "OdysseyStealer", "RustBucket",
                                          "XLoader", "MetaStealer", "RealstStealer", "Shlayer", "Adload", "Pirrit", "macOS", "Mach-O", "dmg"]

    nonisolated static func updateBazaar(key: String) async throws -> String {
        guard key.allSatisfy({ $0.isLetter || $0.isNumber }) else { throw UpdateError("the Auth-Key has unexpected characters") }
        var added = 0, seen = 0

        // Everything submitted in the last 48 hours.
        let recent = URL(string: "https://mb-api.abuse.ch/v2/files/exports/\(key)/recent.csv")!
        let (csv, resp) = try await URLSession.shared.data(from: recent)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw UpdateError("Auth-Key was rejected") }
        var rows: [(sha: String, name: String)] = []
        for line in String(decoding: csv, as: UTF8.self).split(separator: "\n") where !line.hasPrefix("#") {
            let fields = line.matches(of: #/"([^"]*)"/#).map { String($0.1) }
            guard fields.count > 8 else { continue }
            rows.append((fields[1], fields[8].isEmpty || fields[8] == "n/a" ? "Unnamed sample" : fields[8]))
        }
        seen += rows.count
        added += Store.shared.addHashes(rows, source: "MalwareBazaar")

        // Full history for macOS families.
        for tag in macFamilies {
            var req = URLRequest(url: URL(string: "https://mb-api.abuse.ch/api/v1/")!)
            req.httpMethod = "POST"
            req.setValue(key, forHTTPHeaderField: "Auth-Key")
            req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            req.httpBody = Data("query=get_taginfo&tag=\(tag)&limit=1000".utf8)
            guard let (data, _) = try? await URLSession.shared.data(for: req),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let items = json["data"] as? [[String: Any]] else { continue }
            let tagged = items.compactMap { i -> (sha: String, name: String)? in
                guard let s = i["sha256_hash"] as? String else { return nil }
                return (s, (i["signature"] as? String) ?? tag)
            }
            seen += tagged.count
            added += Store.shared.addHashes(tagged, source: "MalwareBazaar")
        }
        Store.shared.setMeta("bazaar.updated", Date().formatted(date: .abbreviated, time: .shortened))
        return "\(added.grouped) new of \(seen.grouped) checked"
    }

    /// Every malware file hash ThreatFox listed in the past week, the most its API gives.
    nonisolated static func updateThreatFox(key: String) async throws -> String {
        guard key.allSatisfy({ $0.isLetter || $0.isNumber }) else { throw UpdateError("the Auth-Key has unexpected characters") }
        var req = URLRequest(url: URL(string: "https://threatfox-api.abuse.ch/api/v1/")!)
        req.httpMethod = "POST"
        req.setValue(key, forHTTPHeaderField: "Auth-Key")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = Data(#"{"query":"get_iocs","days":7}"#.utf8)
        let (data, resp) = try await URLSession.shared.data(for: req)
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: break
        case 401, 403: throw UpdateError("Auth-Key was rejected")
        case let c: throw UpdateError("ThreatFox returned an error (\(c))")
        }
        let rows = threatFoxHashes(data)
        return "\(Store.shared.addHashes(rows, source: "ThreatFox").grouped) new of \(rows.count.grouped) malware hashes"
    }

    /// The file hashes among ThreatFox's indicators. Its docs don't name the hash type, so a SHA-256 is any indicator that
    /// is one: 64 hex digits, which no address or shorter hash is.
    nonisolated static func threatFoxHashes(_ data: Data) -> [(sha: String, name: String)] {
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        return (json?["data"] as? [[String: Any]] ?? []).compactMap { i in
            guard let s = (i["ioc"] as? String)?.lowercased(), Data(hex: s)?.count == 32 else { return nil }
            return (s, i["malware_printable"] as? String ?? "ThreatFox indicator")
        }
    }

    nonisolated static func updateClam() async throws -> String {
        let r = sh(Paths.freshclam, ["--quiet"])
        var total = 0, version = ""
        for db in ["main", "daily", "bytecode"] {
            let file = ["cvd", "cld"].map { "\(Paths.clamDB)/\(db).\($0)" }.first { FileManager.default.fileExists(atPath: $0) }
            guard let file else { continue }
            let info = sh(Paths.sigtool, ["--info=\(file)"]).out
            for line in info.split(separator: "\n") {
                if line.hasPrefix("Signatures: ") { total += Int(line.dropFirst(12)) ?? 0 }
                if db == "daily", line.hasPrefix("Version: ") { version = String(line.dropFirst(9)) }
            }
        }
        Store.shared.setMeta("clam.count", String(total))
        Store.shared.setMeta("clam.version", version.isEmpty ? "" : "daily \(version)")
        if !r.ok && total == 0 { throw UpdateError(r.err.isEmpty ? "freshclam failed" : r.err) }
        return "\(total.grouped) signatures"
    }

    // MARK: Your own additions

    func importRules(from url: URL) -> String {
        guard Self.compiles(url.path) else { return "\(url.lastPathComponent) has errors and wasn't added." }
        let dest = Paths.rules.appending(path: "custom/\(url.deletingPathExtension().lastPathComponent).yar")
        try? FileManager.default.removeItem(at: dest)
        do { try FileManager.default.copyItem(at: url, to: dest) } catch { return error.localizedDescription }
        refresh()
        return "Added \(Self.countRules(dest.path)) rules from \(url.lastPathComponent)."
    }

    func addHash(_ sha: String, name: String) -> String {
        let s = sha.trimmingCharacters(in: .whitespaces).lowercased()
        guard Data(hex: s) != nil else { return "That isn't a SHA-256 hash (64 hex characters)." }
        Store.shared.addHashes([(s, name.isEmpty ? "Added by you" : name)], source: "You")
        refresh()
        return "Added."
    }
}

/// Deadfall's own heuristics for macOS infostealers and droppers. Written for scripts,
/// AppleScript, plists and unpacked payloads; Apple's and YARA-Forge's rules cover compiled families.
let heuristicRules = #"""
rule Deadfall_Stealer_BrowserKeyRequest {
  meta: description = "Asks the keychain for a browser's Safe Storage key, which decrypts saved passwords, and packs or uploads what it gets"
  strings:
    $a = "find-generic-password" ascii wide
    $b = "Safe Storage" ascii wide
    // The key request alone is how yt-dlp, gallery-dl and browser_cookie3 read your own cookies: a stealer also sends them off.
    $c1 = /curl\s.{0,80}-(F|-form|-data-binary|T)/ ascii      // "." stops at a newline; the shared "-" keeps YARA fast
    $c2 = "ditto -c" ascii
    $c3 = /zip\s+-r/ ascii
  condition: filesize < 50MB and $a and $b and any of ($c*)
}

rule Deadfall_Stealer_FakePasswordPrompt {
  meta: description = "Shows a password dialog from a script"
  strings:
    $d = "display dialog" ascii wide nocase
    $h = "hidden answer" ascii wide nocase
    $p = "password" ascii wide nocase
    $lib = "tinyfd_" ascii                    // tinyfiledialogs, an open-source dialog library apps bundle
  condition: filesize < 50MB and $d and $h and $p and not $lib
}

rule Deadfall_Stealer_PasswordCheck {
  meta: description = "Verifies a captured login password with dscl"
  strings:
    $a = /dscl\s+(\.|\/Local\/Default)\s+-?authonly/ ascii wide
  condition: filesize < 50MB and $a
}

rule Deadfall_Stealer_WalletSweep {
  meta: description = "Targets several crypto wallets alongside browser credentials"
  strings:
    $w1 = "exodus.wallet" ascii wide nocase
    $w2 = ".electrum/wallets" ascii wide
    $w3 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
    $w4 = "Coinomi/wallets" ascii wide
    $w5 = "atomic/Local Storage" ascii wide
    $w6 = "Ledger Live" ascii wide
    $w7 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
    $w8 = "Guarda/Local Storage" ascii wide
    $b1 = "Login Data" ascii wide
    $b2 = "Cookies" ascii wide
    $b3 = "logins.json" ascii wide
  condition: filesize < 50MB and 3 of ($w*) and any of ($b*)
}

rule Deadfall_Stealer_KeychainExfil {
  meta: description = "Copies the login keychain and packs or uploads it"
  strings:
    $k = "login.keychain-db" ascii wide
    $c1 = /curl\s.{0,80}-(F|-form|-data-binary|T)/ ascii      // "." stops at a newline; the shared "-" keeps YARA fast
    $c2 = "ditto -c" ascii
    $c3 = /zip\s+-r/ ascii
  condition: filesize < 50MB and $k and any of ($c*)
}

rule Deadfall_Stealer_FinderFileGrab {
  meta: description = "AppleScript that tells Finder to collect documents by extension"
  strings:
    $f = "application \"Finder\"" ascii nocase
    $d = "duplicate" ascii
    $e1 = "\"txt\"" ascii
    $e2 = "\"pdf\"" ascii
    $e3 = "\"docx\"" ascii
    $e4 = "\"wallet\"" ascii
    $e5 = "\"key\"" ascii
    $e6 = "\"kdbx\"" ascii
  condition: filesize < 10MB and $f and $d and 2 of ($e*)
}

rule Deadfall_Dropper_DecodeAndRun {
  meta: description = "Decodes base64 and pipes it into a shell"
  strings:
    $a = /base64\s+(-d|-D|--decode)[^|\n]{0,60}\|\s*(ba|z|da)?sh/ ascii nocase
    $b = /echo\s+['"]?[A-Za-z0-9+\/=]{80,}['"]?\s*\|\s*base64/ ascii
  condition: filesize < 5MB and any of them
}

rule Deadfall_Persistence_HiddenHomeAgent {
  meta: description = "Launch item that starts a hidden program in a home folder"
  strings:
    $p = "ProgramArguments" ascii
    $r = "RunAtLoad" ascii
    $h = /<string>\/Users\/[^\/<]+\/\.[^\/<]+<\/string>/ ascii
  condition: filesize < 64KB and all of them
}

rule Deadfall_Persistence_TempFolderAgent {
  meta: description = "Launch item that starts a program from a shared temporary folder"
  strings:
    // The program itself lives in a shared temp folder (log paths there are normal).
    $a = /<key>ProgramArguments<\/key>\s*<array>\s*<string>\/(private\/)?(tmp|Users\/Shared)\/[^<]+<\/string>/ ascii
    $b = /<key>Program<\/key>\s*<string>\/(private\/)?(tmp|Users\/Shared)\/[^<]+<\/string>/ ascii
  condition: filesize < 64KB and ($a or $b)
}

rule Deadfall_Evasion_KillTerminal {
  meta: description = "Closes Terminal after running, to hide a pasted command"
  strings:
    $a = /(killall|pkill)\s+(-9\s+)?Terminal/ ascii
    $c = "curl" ascii
  condition: filesize < 5MB and all of them
}

rule Deadfall_Test_EICAR {
  meta: description = "The harmless EICAR antivirus test file"
  strings:
    $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
  condition: filesize < 256 and $e
}
"""#
