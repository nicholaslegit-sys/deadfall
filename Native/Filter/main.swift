import Foundation
import NetworkExtension
import Security

/// No payload inspection, logs, name resolution or network access. Decide only new outgoing sockets.
@objc(DeadfallFilter)
final class DeadfallFilter: NEFilterDataProvider {
    /// macOS gives the filter an audit token. Ask Security for the signed identity,
    /// never look up an app from its display name or a reusable process number.
    private func signingID(_ data: Data?) -> String? {
        guard let data, data.count == MemoryLayout<audit_token_t>.size else { return nil }
        var guest: SecCode?, code: SecStaticCode?, info: CFDictionary?
        let attributes = [kSecGuestAttributeAudit as String: data] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess, let guest,
              SecCodeCopyStaticCode(guest, [], &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, [], &info) == errSecSuccess,
              let details = info as? [String: Any] else { return nil }
        return details[kSecCodeInfoIdentifier as String] as? String
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow, flow.direction == .outbound,
              let policy = filterConfiguration.vendorConfiguration else { return .allow() }
        let host = (socket.remoteEndpoint as? NWHostEndpoint)?.hostname
        if FilterPolicy.deny(host: host, identifiers: [], policy: policy) { return .drop() }
        guard let apps = policy["applications"] as? [String], !apps.isEmpty,
              let identifier = signingID(flow.sourceAppAuditToken) else { return .allow() }
        return FilterPolicy.deny(host: nil, identifiers: [identifier], policy: policy) ? .drop() : .allow()
    }
}

autoreleasepool { NEProvider.startSystemExtensionMode() }
dispatchMain()
