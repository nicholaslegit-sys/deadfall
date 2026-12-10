import Foundation

/// VirusTotal, which reports verdicts from 70+ engines including Bitdefender, Norton (Symantec), Kaspersky and ESET.
/// Lookups send a file's SHA-256 only. Uploading a file for VirusTotal's sandbox is a separate button that asks first.
enum VirusTotal {
    struct Report {
        var flagged: Int
        var total: Int
        var verdicts: [(engine: String, result: String?)]   // well-known engines, in display order
        var link: URL
        var checked = Date()
    }

    /// Answers are kept per hash for a week, so looking at the same file again costs no API credit.
    static let cacheLife: TimeInterval = 7 * 86400
    /// Bigger files need a one-time upload address; Deadfall leaves those to the website.
    static let uploadLimit = 32 * 1024 * 1024
    static let uploadPage = URL(string: "https://www.virustotal.com/gui/home/upload")!

    static let wellKnown = [("BitDefender", "Bitdefender"), ("Symantec", "Norton (Symantec)"), ("Kaspersky", "Kaspersky"),
                            ("ESET-NOD32", "ESET"), ("Sophos", "Sophos"), ("Microsoft", "Microsoft Defender"),
                            ("CrowdStrike", "CrowdStrike"), ("SentinelOne", "SentinelOne"), ("Malwarebytes", "Malwarebytes"),
                            ("Avast", "Avast"), ("McAfeeD", "McAfee"), ("TrendMicro", "Trend Micro")]

    enum Failure: LocalizedError, Equatable {
        case noKey, rateLimited, badKey, forbidden, tooBig, http(Int)
        var errorDescription: String? {
            switch self {
            case .noKey: "Add a VirusTotal API key in Threat database first."
            case .rateLimited: "Your VirusTotal key has used up its requests for now. Free keys get 4 a minute and 500 a day."
            case .badKey: "VirusTotal rejected the API key."
            case .forbidden: "VirusTotal doesn't offer this with your key. Some features need a premium key."
            case .tooBig: "It's over 32 MB zipped, too big to send from Deadfall. You can upload it yourself on VirusTotal's website."
            case .http(let c): "VirusTotal returned an error (\(c))."
            }
        }
    }

    /// Free keys get 4 requests a minute. Every request waits its turn here; cached answers never get this far.
    actor Gate {
        static let limit = 4, window: TimeInterval = 60
        private var sent: [Date] = []

        /// Seconds until one more request fits in the last minute. Pure, so the self-test needn't wait a minute.
        nonisolated static func delay(after sent: [Date], now: Date) -> TimeInterval {
            let recent = sent.filter { now.timeIntervalSince($0) < window }.sorted()
            return recent.count < limit ? 0 : window - now.timeIntervalSince(recent[recent.count - limit])
        }
        func delay() -> TimeInterval { Self.delay(after: sent, now: .now) }
        func turn() async throws {
            while case let wait = Self.delay(after: sent, now: .now), wait > 0 { try await Task.sleep(for: .seconds(wait)) }
            sent = sent.filter { Date.now.timeIntervalSince($0) < Self.window } + [.now]
        }
    }
    static let gate = Gate()

    /// Every call to VirusTotal goes through here: the shared limit, the key, and errors in plain words. 404 is left to the caller.
    private static func send(_ req: URLRequest, waiting: @MainActor (Bool) -> Void) async throws -> (Data, Int) {
        guard let key = Secrets.get("virustotal") else { throw Failure.noKey }
        var req = req
        req.setValue(key, forHTTPHeaderField: "x-apikey")
        let held = await gate.delay() > 0
        if held { await waiting(true) }
        try await gate.turn()
        if held { await waiting(false) }
        let (data, resp) = try await URLSession.shared.data(for: req)
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: return (data, 200)
        case 404: return (data, 404)
        case 429: throw Failure.rateLimited
        case 401: throw Failure.badKey
        case 403: throw Failure.forbidden
        case let c: throw Failure.http(c)
        }
    }

    private static func api(_ path: String) -> URLRequest { URLRequest(url: URL(string: "https://www.virustotal.com/api/v3/" + path)!) }

    /// nil means VirusTotal has never seen this file.
    static func lookup(_ sha256: String, refresh: Bool = false, waiting: @MainActor (Bool) -> Void = { _ in }) async throws -> Report? {
        guard let raw = Data(hex: sha256) else { throw Failure.http(400) }      // never put anything but a digest in the URL
        let sha256 = raw.hex
        let link = URL(string: "https://www.virustotal.com/gui/file/\(sha256)")!
        if !refresh, let c = Store.shared.cachedVT(raw), c.at > .now - cacheLife {
            if c.total < 0 { return nil }                                   // cached "never seen"
            let pairs = (try? JSONDecoder().decode([[String?]].self, from: Data(c.detail.utf8))) ?? []
            return Report(flagged: c.flagged, total: c.total,
                          verdicts: pairs.compactMap { $0.count == 2 ? ($0[0] ?? "", $0[1]) : nil }, link: link, checked: c.at)
        }
        let (data, status) = try await send(api("files/\(sha256)"), waiting: waiting)
        if status == 404 {
            Store.shared.saveVT(raw, flagged: 0, total: -1, detail: "")
            return nil
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let attrs = (json["data"] as? [String: Any])?["attributes"] as? [String: Any],
              let stats = attrs["last_analysis_stats"] as? [String: Int],
              let results = attrs["last_analysis_results"] as? [String: [String: Any]]
        else { throw Failure.http(200) }
        let flagged = stats["malicious", default: 0] + stats["suspicious", default: 0]
        let total = stats.filter { ["malicious", "suspicious", "undetected", "harmless"].contains($0.key) }.values.reduce(0, +)
        let verdicts = wellKnown.compactMap { id, name -> (String, String?)? in
            guard let r = results[id] else { return nil }
            let category = r["category"] as? String ?? ""
            return (name, ["malicious", "suspicious"].contains(category) ? (r["result"] as? String ?? category) : nil)
        }
        if let json = try? JSONEncoder().encode(verdicts.map { [$0.0, $0.1] as [String?] }) {
            Store.shared.saveVT(raw, flagged: flagged, total: total, detail: String(decoding: json, as: UTF8.self))
        }
        return Report(flagged: flagged, total: total, verdicts: verdicts, link: link)
    }

    // MARK: Upload, for the sandbox

    /// The body of a one-file multipart/form-data upload, in VirusTotal's "file" field.
    static func multipart(_ file: Data, filename: String, boundary: String) -> Data {
        let name = filename.filter { !"\"\r\n\\".contains($0) }
        var body = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"\(name)\"\r\n".utf8)
        body += Data("Content-Type: application/octet-stream\r\n\r\n".utf8) + file + Data("\r\n--\(boundary)--\r\n".utf8)
        return body
    }

    /// Uploads a file (32 MB at most) and returns the id of VirusTotal's analysis.
    // ponytail: no /files/upload_url for bigger files; add it (https only, www.virustotal.com only) if apps over 32 MB zipped matter.
    static func upload(_ file: URL, waiting: @MainActor (Bool) -> Void = { _ in }) async throws -> String {
        let size = (try? FileManager.default.attributesOfItem(atPath: file.path)[.size] as? Int) ?? 0
        guard size <= uploadLimit else { throw Failure.tooBig }
        let boundary = "deadfall-\(UUID().uuidString)"
        var req = api("files")
        req.httpMethod = "POST"
        req.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        req.httpBody = multipart(try Data(contentsOf: file), filename: file.lastPathComponent, boundary: boundary)
        let (data, status) = try await send(req, waiting: waiting)
        guard status == 200, let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = (json["data"] as? [String: Any])?["id"] as? String else { throw Failure.http(status) }
        return id
    }

    /// Asks every 20 seconds whether the scan is done. false after ten minutes: VirusTotal is still busy.
    static func waitForAnalysis(_ id: String, waiting: @MainActor (Bool) -> Void = { _ in }) async throws -> Bool {
        guard !id.isEmpty, id.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "=-_:".contains($0)) }) else { throw Failure.http(400) }
        let end = Date.now + 600
        while true {
            let (data, status) = try await send(api("analyses/\(id)"), waiting: waiting)
            let attrs = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])
                .flatMap { ($0["data"] as? [String: Any])?["attributes"] as? [String: Any] }
            if status == 200, attrs?["status"] as? String == "completed" { return true }
            if Date.now + 20 > end { return false }
            try await Task.sleep(for: .seconds(20))
        }
    }

    // MARK: Sandbox reports

    /// What VirusTotal's sandboxes saw the file do, merged across sandboxes. Every field may be missing.
    struct Behaviour {
        var opened: [String] = [], written: [String] = [], deleted: [String] = [], commands: [String] = [], processes: [String] = []
        var hosts: [String] = [], urls: [String] = [], traffic: [String] = [], techniques: [String] = [], verdicts: [String] = [], tags: [String] = []

        init(json: Data) {
            let d = ((try? JSONSerialization.jsonObject(with: json)) as? [String: Any])?["data"] as? [String: Any] ?? [:]
            func list(_ k: String) -> [String] { (d[k] as? [Any] ?? []).compactMap { $0 as? String } }
            func each(_ k: String, _ f: ([String: Any]) -> String?) -> [String] { (d[k] as? [Any] ?? []).compactMap { ($0 as? [String: Any]).flatMap(f) } }
            (opened, written, deleted) = (list("files_opened"), list("files_written"), list("files_deleted"))
            (commands, processes, verdicts, tags) = (list("command_executions"), list("processes_created"), list("verdicts"), list("tags"))
            hosts = each("dns_lookups") { $0["hostname"] as? String }
            urls = each("http_conversations") { $0["url"] as? String }
            traffic = each("ip_traffic") { e in (e["destination_ip"] as? String).map { ip in e["destination_port"].map { "\(ip):\($0)" } ?? ip } }
            techniques = each("mitre_attack_techniques") { e in
                (e["id"] as? String).map { id in [id, e["signature_description"] as? String].compactMap { $0 }.joined(separator: ": ") }
            }
        }

        var isEmpty: Bool { [opened, written, deleted, commands, processes, hosts, urls, traffic, techniques, verdicts, tags].allSatisfy(\.isEmpty) }

        /// What stealers go for: keychains, privacy permissions, startup items, browser passwords.
        static let sensitive = ["/Library/Keychains/", "TCC.db", "LaunchAgents", "LaunchDaemons", "Safe Storage", "Login Data"]
        var highlights: [String] {
            var seen = Set<String>()
            return (opened + written + deleted + commands).filter { s in Self.sensitive.contains { s.contains($0) } && seen.insert(s).inserted }
        }
    }

    /// nil when there's no sandbox report yet. Throws .forbidden when VirusTotal keeps these for premium keys.
    static func behaviour(_ sha256: String, waiting: @MainActor (Bool) -> Void = { _ in }) async throws -> Behaviour? {
        guard let raw = Data(hex: sha256) else { throw Failure.http(400) }
        let (data, status) = try await send(api("files/\(raw.hex)/behaviour_summary"), waiting: waiting)
        let b = Behaviour(json: data)
        return status == 404 || b.isEmpty ? nil : b
    }
}
