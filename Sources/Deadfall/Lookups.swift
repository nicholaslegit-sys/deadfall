import Foundation

/// Second opinions on a file beyond VirusTotal, from free services. Each gets the file's SHA-256 and nothing else, and
/// only when you press Check other sources. One that needs a key is skipped until you add it under Keys.
enum Lookups {
    enum Tone { case bad, notice, good, unknown, failed }
    struct Answer: Identifiable { var id: String { source }; let source: String; let tone: Tone; let text: String; var link: URL? = nil }
    struct Service: Identifiable { let id: String; let name: String; let key: String?; var keyOptional = false }

    /// The abuse.ch Auth-Key, saved under its first service's name, opens all three of abuse.ch's.
    nonisolated static let services = [
        Service(id: "circl", name: "CIRCL hashlookup", key: nil),
        Service(id: "otx", name: "AlienVault OTX", key: "otx", keyOptional: true),
        Service(id: "bazaar", name: "MalwareBazaar", key: "malwarebazaar"),
        Service(id: "threatfox", name: "ThreatFox", key: "malwarebazaar"),
        Service(id: "urlhaus", name: "URLhaus", key: "malwarebazaar"),
        Service(id: "metadefender", name: "MetaDefender", key: "metadefender"),
    ]

    nonisolated static func ready(keys: (String) -> String?) -> [Service] {
        services.filter { s in s.key.map { s.keyOptional || keys($0) != nil } ?? true }
    }

    nonisolated static func request(_ s: Service, _ sha: String, key: String?) -> URLRequest {
        func post(_ url: String, _ body: String, json: Bool = false) -> URLRequest {
            var r = URLRequest(url: URL(string: url)!)
            r.httpMethod = "POST"
            r.setValue(json ? "application/json" : "application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            r.httpBody = Data(body.utf8)
            return r
        }
        var r: URLRequest
        switch s.id {
        case "circl": r = URLRequest(url: URL(string: "https://hashlookup.circl.lu/lookup/sha256/\(sha)")!)
        case "otx": r = URLRequest(url: URL(string: "https://otx.alienvault.com/api/v1/indicators/file/\(sha)/general")!)
        case "bazaar": r = post("https://mb-api.abuse.ch/api/v1/", "query=get_info&hash=\(sha)")
        case "threatfox": r = post("https://threatfox-api.abuse.ch/api/v1/", #"{"query":"search_hash","hash":"\#(sha)"}"#, json: true)
        case "urlhaus": r = post("https://urlhaus-api.abuse.ch/v1/payload/", "sha256_hash=\(sha)")
        default: r = URLRequest(url: URL(string: "https://api.metadefender.com/v4/hash/\(sha)")!)
        }
        let header = ["otx": "X-OTX-API-KEY", "metadefender": "apikey"][s.id] ?? "Auth-Key"
        if let key { r.setValue(key, forHTTPHeaderField: header) }
        r.timeoutInterval = 20
        return r
    }

    /// What a service's reply says about the file. Pure, so the self-test can feed it replies.
    nonisolated static func answer(_ s: Service, sha: String, status: Int, data: Data) -> Answer {
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let first = (json["data"] as? [[String: Any]])?.first
        func say(_ tone: Tone, _ text: String, _ link: String? = nil) -> Answer { Answer(source: s.name, tone: tone, text: text, link: link.flatMap(URL.init(string:))) }
        switch status {
        case 401, 403: return say(.failed, "\(s.name) rejected the key. Check it under Keys on the Threat database page.")
        case 429: return say(.failed, "Your \(s.name) key has used up its lookups for now.")
        default: break
        }
        switch (s.id, status) {
        case ("circl", 200):
            if let bad = json["KnownMalicious"] as? String, !bad.isEmpty { return say(.bad, "Listed as malicious by \(bad).") }
            let product = (json["ProductCode"] as? [String: Any])?["ProductName"] as? String
            return say(.good, "A known file" + ((json["FileName"] as? String).map { ": \($0)" } ?? "") + (product.map { ", from \($0)" } ?? "") + ".")
        case ("circl", 404): return say(.unknown, "Not in its library of known software.")
        case ("otx", 200):
            let pulses = json["pulse_info"] as? [String: Any]
            let count = pulses?["count"] as? Int ?? 0
            guard count > 0 else { return say(.unknown, "In no community threat reports.") }
            var families: [String] = []
            for p in pulses?["pulses"] as? [[String: Any]] ?? [] {
                for f in p["malware_families"] as? [[String: Any]] ?? [] {
                    if let name = f["display_name"] as? String, !families.contains(name) { families.append(name) }
                }
            }
            return say(.notice, "Named in \(counted(count, "community threat report"))" + (families.isEmpty ? "." : ": " + families.prefix(3).joined(separator: ", ") + "."),
                       "https://otx.alienvault.com/indicator/file/\(sha)")
        case ("bazaar", 200) where json["query_status"] as? String == "ok":
            let family = first?["signature"] as? String
            let seen = (first?["first_seen"] as? String).map { ", first seen \($0.prefix(10))" } ?? ""
            return say(.bad, "A known malware sample" + (family.map { ": \($0)" } ?? "") + seen + ".", "https://bazaar.abuse.ch/sample/\(sha)/")
        case ("bazaar", 200): return say(.unknown, "Not a sample it holds.")
        case ("threatfox", 200) where json["query_status"] as? String == "ok" && first != nil:
            return say(.bad, "Listed as a sign of " + (first?["malware_printable"] as? String ?? "malware") + ".",
                       "https://threatfox.abuse.ch/browse.php?search=ioc%3A\(sha)")
        case ("threatfox", 200): return say(.unknown, "Not among its indicators.")
        case ("urlhaus", 200) where json["query_status"] as? String == "ok":
            let urls = json["url_count"] as? Int ?? Int(json["url_count"] as? String ?? "") ?? 0
            let family = (json["signature"] as? String).map { " (\($0))" } ?? ""
            return say(.bad, "Spread from \(counted(urls, "web address", "web addresses"))\(family).", "https://urlhaus.abuse.ch/browse.php?search=\(sha)")
        case ("urlhaus", 200): return say(.unknown, "Never seen spread from a web address.")
        case ("metadefender", 200):
            let r = json["scan_results"] as? [String: Any]
            let flagged = r?["total_detected_avs"] as? Int ?? 0, total = r?["total_avs"] as? Int ?? 0
            let names = Set(((r?["scan_details"] as? [String: Any]) ?? [:]).values.compactMap { ($0 as? [String: Any])?["threat_found"] as? String }.filter { !$0.isEmpty }).sorted()
            return flagged > 0
                ? say(.bad, "\(flagged) of \(total) engines flag it" + (names.isEmpty ? "." : ": " + names.prefix(3).joined(separator: ", ") + "."))
                : say(.good, "None of \(total) engines flag it.")
        case ("metadefender", 404): return say(.unknown, "Never scanned there.")
        default: return say(.failed, "\(s.name) returned an error (\(status)).")
        }
    }

    /// Asks every service that's ready, all at once, and answers in the order of `services`.
    static func check(_ sha: String) async -> [Answer] {
        let sha = sha.lowercased()
        guard Data(hex: sha)?.count == 32 else { return [] }
        let asked = ready { Secrets.get($0) }.map { ($0, $0.key.flatMap { Secrets.get($0) }) }
        return await withTaskGroup(of: (Int, Answer).self) { group in
            for (i, (s, key)) in asked.enumerated() {
                group.addTask {
                    guard let (data, resp) = try? await URLSession.shared.data(for: request(s, sha, key: key)) else {
                        return (i, Answer(source: s.name, tone: .failed, text: "Couldn't reach \(s.name)."))
                    }
                    return (i, answer(s, sha: sha, status: (resp as? HTTPURLResponse)?.statusCode ?? 0, data: data))
                }
            }
            return await group.reduce(into: []) { $0.append($1) }.sorted { $0.0 < $1.0 }.map(\.1)
        }
    }
}
