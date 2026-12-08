import Foundation

/// Looks up a file's SHA-256 on VirusTotal, which reports verdicts from 70+ engines
/// including Bitdefender, Norton (Symantec), Kaspersky and ESET. Only the hash is sent, never the file.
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

    static let wellKnown = [("BitDefender", "Bitdefender"), ("Symantec", "Norton (Symantec)"), ("Kaspersky", "Kaspersky"),
                            ("ESET-NOD32", "ESET"), ("Sophos", "Sophos"), ("Microsoft", "Microsoft Defender"),
                            ("CrowdStrike", "CrowdStrike"), ("SentinelOne", "SentinelOne"), ("Malwarebytes", "Malwarebytes"),
                            ("Avast", "Avast"), ("McAfeeD", "McAfee"), ("TrendMicro", "Trend Micro")]

    enum Failure: LocalizedError {
        case noKey, rateLimited, badKey, http(Int)
        var errorDescription: String? {
            switch self {
            case .noKey: "Add a VirusTotal API key in Threat database first."
            case .rateLimited: "VirusTotal's free tier allows 4 lookups a minute. Try again shortly."
            case .badKey: "VirusTotal rejected the API key."
            case .http(let c): "VirusTotal returned an error (\(c))."
            }
        }
    }

    /// nil means VirusTotal has never seen this file.
    static func lookup(_ sha256: String, refresh: Bool = false) async throws -> Report? {
        guard let raw = Data(hex: sha256) else { throw Failure.http(400) }      // never put anything but a digest in the URL
        let sha256 = raw.hex
        let link = URL(string: "https://www.virustotal.com/gui/file/\(sha256)")!
        if !refresh, let c = Store.shared.cachedVT(raw), c.at > .now - cacheLife {
            if c.total < 0 { return nil }                                   // cached "never seen"
            let pairs = (try? JSONDecoder().decode([[String?]].self, from: Data(c.detail.utf8))) ?? []
            return Report(flagged: c.flagged, total: c.total,
                          verdicts: pairs.compactMap { $0.count == 2 ? ($0[0] ?? "", $0[1]) : nil }, link: link, checked: c.at)
        }
        guard let key = Secrets.get("virustotal") else { throw Failure.noKey }
        var req = URLRequest(url: URL(string: "https://www.virustotal.com/api/v3/files/\(sha256)")!)
        req.setValue(key, forHTTPHeaderField: "x-apikey")
        let (data, resp) = try await URLSession.shared.data(for: req)
        switch (resp as? HTTPURLResponse)?.statusCode ?? 0 {
        case 200: break
        case 404:
            Store.shared.saveVT(raw, flagged: 0, total: -1, detail: "")
            return nil
        case 429: throw Failure.rateLimited
        case 401, 403: throw Failure.badKey
        case let c: throw Failure.http(c)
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
}
