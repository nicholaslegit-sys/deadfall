import Foundation

/// Who attacks Macs, and how, from two free sources that need no key: MITRE ATT&CK (the techniques attackers use on
/// macOS, and the groups documented using Mac malware) and CISA's catalog of vulnerabilities exploited in the wild
/// (the Apple ones, and the weakness, CWE, behind each). Update now fetches them; only a small summary is kept.
enum Intel {
    struct Tactic: Codable, Hashable { var id: String; var name: String }
    struct Technique: Codable, Hashable { var id: String; var name: String; var tactics: [String] }
    struct Group: Codable, Hashable, Identifiable { var id: String; var name: String; var aliases: [String]; var uses: [String]; var about: String }
    struct Attack: Codable {
        var version: String
        var tactics: [Tactic]
        var techniques: [Technique]
        var malware: [String]
        var groups: [Group]
        /// ATT&CK retires and renumbers techniques between releases ("revoked-by"): old ID to its replacement.
        var renamed: [String: String]
    }
    struct Bug: Codable, Hashable, Identifiable { var id: String { cve }; var cve: String; var product: String; var name: String; var added: String; var cwes: [String]; var ransomware: Bool }
    struct Exploited: Codable { var version: String; var total: Int; var apple: [Bug] }

    // MARK: MITRE ATT&CK

    /// The macOS slice of ATT&CK's enterprise bundle (STIX 2.1 JSON). Mac malware is malware built for Macs, or
    /// cross-platform malware whose own description names the Mac: tools like Cobalt Strike list macOS too, but a group
    /// using one hasn't been shown to go after Macs. A group counts when it used Mac malware or a Mac-only technique.
    nonisolated static func attack(_ data: Data) -> Attack? {
        guard let bundle = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let objects = bundle["objects"] as? [[String: Any]] else { return nil }
        func live(_ o: [String: Any]) -> Bool { o["revoked"] as? Bool != true && o["x_mitre_deprecated"] as? Bool != true }
        func id(_ o: [String: Any]) -> String? {
            (o["external_references"] as? [[String: Any]])?.first { $0["source_name"] as? String == "mitre-attack" }?["external_id"] as? String
        }
        func platforms(_ o: [String: Any]) -> [String] { o["x_mitre_platforms"] as? [String] ?? [] }
        func type(_ o: [String: Any]) -> String { o["type"] as? String ?? "" }
        var byRef: [String: [String: Any]] = [:]
        for o in objects { if let r = o["id"] as? String { byRef[r] = o } }
        let mac = objects.filter { live($0) && platforms($0).contains("macOS") }

        let matrix = objects.first { type($0) == "x-mitre-matrix" }
        let tactics = (matrix?["tactic_refs"] as? [String] ?? []).compactMap { byRef[$0] }.compactMap { t in
            (t["x_mitre_shortname"] as? String).map { Tactic(id: $0, name: t["name"] as? String ?? $0) }
        }
        let techniques = mac.filter { type($0) == "attack-pattern" }.compactMap { o -> Technique? in
            guard let i = id(o), let name = o["name"] as? String else { return nil }
            let phases = (o["kill_chain_phases"] as? [[String: Any]] ?? [])
                .filter { $0["kill_chain_name"] as? String == "mitre-attack" }.compactMap { $0["phase_name"] as? String }
            return Technique(id: i, name: name, tactics: phases)
        }.sorted { $0.id < $1.id }
        let malware = mac.filter { o in
            type(o) == "malware" && (!platforms(o).contains("Windows") || (o["description"] as? String)?.contains(#/\b(macOS|OS X|OSX|Mac)\b/#) == true)
        }
        let macRefs = Set(malware.compactMap { $0["id"] as? String })
            .union(mac.filter { type($0) == "attack-pattern" && platforms($0) == ["macOS"] }.compactMap { $0["id"] as? String })

        var uses: [String: Set<String>] = [:], renamed: [String: String] = [:]
        for r in objects where type(r) == "relationship" && live(r) {
            guard let s = r["source_ref"] as? String, let t = r["target_ref"] as? String else { continue }
            switch r["relationship_type"] as? String {
            case "uses" where s.hasPrefix("intrusion-set--") && macRefs.contains(t):
                if let name = byRef[t]?["name"] as? String { uses[s, default: []].insert(name) }
            case "revoked-by":
                if let old = byRef[s].flatMap(id), let new = byRef[t].flatMap(id), old != new { renamed[old] = new }
            default: break
            }
        }
        let groups = uses.compactMap { ref, used -> Group? in
            guard let g = byRef[ref], live(g), let i = id(g), let name = g["name"] as? String else { return nil }
            return Group(id: i, name: name, aliases: (g["aliases"] as? [String] ?? []).filter { $0 != name },
                         uses: used.sorted(), about: firstSentence(g["description"] as? String ?? ""))
        }.sorted { ($0.uses.count, $1.name) > ($1.uses.count, $0.name) }
        let version = objects.first { type($0) == "x-mitre-collection" }?["x_mitre_version"] as? String ?? ""
        return Attack(version: version, tactics: tactics, techniques: techniques, malware: malware.compactMap { $0["name"] as? String }.sorted(),
                      groups: groups, renamed: renamed)
    }

    /// ATT&CK descriptions are Markdown with citations: the first sentence, as plain text.
    nonisolated static func firstSentence(_ s: String) -> String {
        let plain = s.replacing(#/\[([^\]]+)\]\([^)]*\)/#) { String($0.1) }.replacing(#/\s*\(Citation:[^)]*\)/#, with: "")
        let end = plain.firstRange(of: #/\.\s/#).map { plain[..<$0.lowerBound] + "." } ?? Substring(plain)
        return end.count > 280 ? String(end.prefix(279)) + "…" : String(end)
    }

    /// The ATT&CK techniques each of the helper's rules catches, by today's IDs. Every rule is here, even one that
    /// maps to none: the self-test checks this against the helper's own list.
    nonisolated static let caught: [String: [String]] = [
        "decoy": ["T1552.001", "T1552.004"],
        "guarded-file": ["T1555.001", "T1005"],
        "browser-credentials": ["T1555.003", "T1539"],
        "notes-grab": ["T1005", "T1059.002"],
        "fake-password-prompt": ["T1056.002"],
        "password-check": ["T1056.002"],
        "browser-key": ["T1555.001", "T1555.003"],
        "finder-file-grab": ["T1005", "T1059.002", "T1119"],
        "archive-upload": ["T1560.001", "T1041"],
        "ransomware": ["T1486"],
        "crypto-miner": ["T1496.001"],
        "hidden-home-binary": ["T1564.001"],
        "pipe-to-shell": ["T1059.004", "T1105"],
        "unsigned-temp": ["T1204.002"],
        "terminal-killed": ["T1070"],
        "gatekeeper-off": ["T1553.001", "T1685"],
        "gatekeeper-override": ["T1553.001"],
        "persistence": ["T1543.001", "T1543.004", "T1547.015"],
        "xprotect": [],                                   // Apple's scanner names a family, not a technique
        "new-user": ["T1136.001"],
        "screen-sharing": ["T1021.005", "T1219"],
        "tamper": ["T1685"],
        "first-run": ["T1204.002"],
        "disk-image-script": ["T1204.002"],
        "loader": ["T1105", "T1204.002"],
        "backup-wipe": ["T1490"],
        "permission": ["T1548.006"],
        "startup-changed": ["T1546.004", "T1053.003", "T1543.001"],
        "backdoor-access": ["T1098.004", "T1548.003", "T1556.003"],
        "traffic-hijack": ["T1557", "T1553.004", "T1090"],
        "script-editor": ["T1059.002", "T1204.002", "T1105"],
        "reverse-shell": ["T1059.004"],
        "wallet-changed": ["T1554"],
    ]

    /// A technique's current ID: renamed ones followed to the end, a few steps at most.
    nonisolated static func current(_ id: String, in a: Attack) -> String {
        var i = id
        for _ in 0..<5 { guard let next = a.renamed[i] else { break }; i = next }
        return i
    }

    /// The macOS techniques the helper watches for, by `rules` (the helper's own, unless a test passes others).
    nonisolated static func covered(_ a: Attack, by rules: [String: [String]] = caught) -> Set<String> {
        Set(rules.values.joined().map { current($0, in: a) }).intersection(a.techniques.map(\.id))
    }

    /// Your catches, counted by technique, most first.
    nonisolated static func seen(_ rules: [String], in a: Attack, by map: [String: [String]] = caught) -> [(technique: Technique, count: Int)] {
        let byID = Dictionary(a.techniques.map { ($0.id, $0) }, uniquingKeysWith: { x, _ in x })
        var counts: [String: Int] = [:]
        for r in rules { for t in Set((map[r] ?? []).map { current($0, in: a) }) { counts[t, default: 0] += 1 } }
        return counts.compactMap { k, n in byID[k].map { ($0, n) } }.sorted { ($0.count, $1.technique.id) > ($1.count, $0.technique.id) }
    }

    // MARK: CISA's Known Exploited Vulnerabilities

    nonisolated static func exploited(_ data: Data) -> Exploited? {
        guard let d = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let all = d["vulnerabilities"] as? [[String: Any]] else { return nil }
        let apple = all.filter { $0["vendorProject"] as? String == "Apple" }.compactMap { v -> Bug? in
            guard let cve = v["cveID"] as? String else { return nil }
            return Bug(cve: cve, product: v["product"] as? String ?? "", name: v["vulnerabilityName"] as? String ?? cve,
                       added: v["dateAdded"] as? String ?? "", cwes: v["cwes"] as? [String] ?? [],
                       ransomware: v["knownRansomwareCampaignUse"] as? String == "Known")
        }.sorted { ($0.added, $0.cve) > ($1.added, $1.cve) }
        return Exploited(version: d["catalogVersion"] as? String ?? "", total: all.count, apple: apple)
    }

    /// How many were added to the catalog on or after `date` (its dates are plain YYYY-MM-DD).
    nonisolated static func added(_ bugs: [Bug], since date: Date) -> Int {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd"
        let from = f.string(from: date)
        return bugs.filter { $0.added >= from }.count
    }

    /// The weaknesses behind the bugs, most common first.
    nonisolated static func weaknesses(_ bugs: [Bug]) -> [(cwe: String, count: Int)] {
        var n: [String: Int] = [:]
        for b in bugs { for c in Set(b.cwes) { n[c, default: 0] += 1 } }
        return n.map { ($0.key, $0.value) }.sorted { ($0.count, $1.cwe) > ($1.count, $0.cwe) }
    }

    /// Plain names for the weaknesses behind exploited Apple bugs and MITRE's Top 25. Others show their number.
    nonisolated static let cweNames: [String: String] = [
        "CWE-20": "Input that isn't checked", "CWE-22": "Path traversal", "CWE-77": "Command injection",
        "CWE-78": "OS command injection", "CWE-79": "Cross-site scripting", "CWE-89": "SQL injection", "CWE-94": "Code injection",
        "CWE-119": "Memory buffer overflow", "CWE-120": "Classic buffer overflow", "CWE-125": "Out-of-bounds read",
        "CWE-190": "Integer overflow", "CWE-200": "Leaks sensitive information", "CWE-254": "Security feature flaw",
        "CWE-264": "Permissions and access control flaw", "CWE-269": "Improper privilege management", "CWE-287": "Improper authentication",
        "CWE-295": "Certificate not checked properly", "CWE-306": "Missing authentication", "CWE-352": "Cross-site request forgery",
        "CWE-362": "Race condition", "CWE-367": "Time-of-check, time-of-use race", "CWE-400": "Uncontrolled resource use",
        "CWE-415": "Memory freed twice", "CWE-416": "Use after free", "CWE-434": "Dangerous file upload",
        "CWE-476": "Null pointer dereference", "CWE-502": "Unsafe deserialization", "CWE-665": "Improper initialization",
        "CWE-667": "Improper locking", "CWE-754": "Unusual conditions not checked", "CWE-787": "Out-of-bounds write",
        "CWE-798": "Hard-coded credentials", "CWE-843": "Type confusion", "CWE-862": "Missing authorization",
        "CWE-863": "Incorrect authorization", "CWE-918": "Server-side request forgery", "CWE-1173": "Validation framework misused",
    ]

    // MARK: Fetching and keeping

    nonisolated static var folder: URL { Paths.support.appending(path: "Intel") }

    nonisolated static func load<T: Decodable>(_ name: String) -> T? {
        (try? Data(contentsOf: folder.appending(path: name))).flatMap { try? JSONDecoder().decode(T.self, from: $0) }
    }

    nonisolated static func keep(_ value: some Encodable, as name: String) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try JSONEncoder().encode(value).write(to: folder.appending(path: name), options: .atomic)
    }

    /// About 55 MB, fetched only when ATT&CK publishes a new release (twice a year); a summary of a few hundred KB is kept.
    nonisolated static func updateAttack() async throws -> String {
        let api = URL(string: "https://api.github.com/repos/mitre-attack/attack-stix-data/releases/latest")!
        let (data, _) = try await URLSession.shared.data(from: api)
        guard let rel = try JSONSerialization.jsonObject(with: data) as? [String: Any], let tag = rel["tag_name"] as? String,
              let asset = (rel["assets"] as? [[String: Any]])?.first(where: { ($0["name"] as? String) == "enterprise-attack.json" }),
              let link = (asset["browser_download_url"] as? String).flatMap(URL.init(string:))
        else { throw ThreatDB.UpdateError("couldn't read the latest ATT&CK release") }
        if Store.shared.meta("attack.version") == tag, let a: Attack = load("attack.json") {
            return "already current (\(tag), \(a.techniques.count) Mac techniques)"
        }
        let (file, resp) = try await URLSession.shared.download(from: link)
        defer { try? FileManager.default.removeItem(at: file) }
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw ThreatDB.UpdateError("the ATT&CK download failed") }
        let summary = try autoreleasepool { try attack(Data(contentsOf: file, options: .mappedIfSafe)) }
        guard let a = summary, !a.techniques.isEmpty else { throw ThreatDB.UpdateError("the ATT&CK download couldn't be read") }
        try keep(a, as: "attack.json")
        Store.shared.setMeta("attack.version", tag)
        return "\(tag), \(a.techniques.count) Mac techniques, \(a.groups.count) groups"
    }

    /// About 2 MB.
    nonisolated static func updateExploited() async throws -> String {
        let url = URL(string: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")!
        let (data, resp) = try await URLSession.shared.data(from: url)
        guard (resp as? HTTPURLResponse)?.statusCode == 200, let e = exploited(data), e.total > 0
        else { throw ThreatDB.UpdateError("CISA's catalog couldn't be read") }
        try keep(e, as: "exploited.json")
        return "catalog \(e.version), \(e.apple.count) Apple bugs"
    }
}
