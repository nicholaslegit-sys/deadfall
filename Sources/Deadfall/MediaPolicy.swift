import Foundation

struct USBVolume: Equatable {
    let path: String
    let device: String
    let volumeID: String?

    /// Match the exact mount, excluding disk images, network shares and internal storage.
    init?(path: String, properties: [String: Any]) {
        guard path.hasPrefix("/Volumes/"), (path as NSString).deletingLastPathComponent == "/Volumes",
              properties["MountPoint"] as? String == path,
              properties["Internal"] as? Bool == false,
              (properties["BusProtocol"] as? String)?.uppercased() == "USB",
              let device = properties["DeviceIdentifier"] as? String, !device.isEmpty else { return nil }
        self.path = path
        self.device = device
        volumeID = properties["VolumeUUID"] as? String
    }
}

enum DecoyProfile: String, CaseIterable {
    case personal = "Personal", developer = "Developer", wallet = "Wallets", all = "All available"

    var groups: Set<String> {
        switch self {
        case .personal: return ["Browsers", "Messaging"]
        case .developer: return ["Browsers", "Developer keys"]
        case .wallet: return ["Browsers", "Wallets"]
        case .all: return ["Browsers", "Developer keys", "Wallets", "Messaging"]
        }
    }

    static func suggested(development: Bool, wallets: Bool) -> Self {
        if development && wallets { return .all }
        if development { return .developer }
        if wallets { return .wallet }
        return .personal
    }
}
