import Foundation
import NetworkExtension

/// No payload inspection, logs, name resolution or network access. Decide only new outgoing sockets.
@objc(DeadfallFilter)
final class DeadfallFilter: NEFilterDataProvider {
    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow, flow.direction == .outbound,
              let endpoint = socket.remoteEndpoint as? NWHostEndpoint,
              let host = FilterPolicy.address(endpoint.hostname),
              let blocked = filterConfiguration.vendorConfiguration?["blocked"] as? [String],
              blocked.contains(host) else { return .allow() }
        return .drop()
    }
}

autoreleasepool { NEProvider.startSystemExtensionMode() }
dispatchMain()
