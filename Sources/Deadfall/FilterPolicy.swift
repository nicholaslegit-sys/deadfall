import Foundation
#if os(Linux)
import Glibc
#else
import Darwin
#endif

enum FilterPolicy {
    /// Numeric endpoints only. Never resolve names from a flow or from user input.
    static func address(_ input: String) -> String? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.utf8.contains(0) else { return nil }
        var v4 = in_addr(), v6 = in6_addr()
        var bytes = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_pton(AF_INET, text, &v4) == 1 {
            guard inet_ntop(AF_INET, &v4, &bytes, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
        } else if inet_pton(AF_INET6, text, &v6) == 1 {
            guard inet_ntop(AF_INET6, &v6, &bytes, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
        } else { return nil }
        let normalized = String(cString: bytes)
        if normalized.hasPrefix("::ffff:"), normalized.contains(".") { return String(normalized.dropFirst(7)) }
        return normalized
    }
}

extension FilterPolicy {
    /// Apply only to outbound socket flows. Timed containment expires in the provider even
    /// if the controlling app has quit. No DNS lookup or payload inspection is needed.
    static func deny(host: String?, identifiers: [String], policy: [String: Any], now: Date = Date()) -> Bool {
        if let until = policy["lockUntil"] as? Double, until > now.timeIntervalSince1970 { return true }
        let apps = policy["applications"] as? [String] ?? []
        if identifiers.contains(where: { !$0.isEmpty && apps.contains($0) }) { return true }
        guard let host, let ip = address(host) else { return false }
        return (policy["blocked"] as? [String] ?? []).contains(ip)
    }
}
