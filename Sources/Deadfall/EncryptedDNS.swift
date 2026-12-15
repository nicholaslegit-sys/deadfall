import AppKit
import SwiftUI

/// Encrypted DNS through a configuration profile, which macOS asks you to approve in System Settings. A DNS app would need
/// Apple's network-extension entitlement; a profile needs nothing, and Deadfall never sits in the path of your traffic.
enum EncryptedDNS {
    enum Benefit: CaseIterable, Identifiable {
        case encrypted, malware, ads, adult, noIP, nonprofit, yourLists
        var id: Self { self }
        var symbol: String {
            switch self {
            case .encrypted: "lock.fill"
            case .malware: "shield.lefthalf.filled"
            case .ads: "hand.raised.fill"
            case .adult: "figure.and.child.holdinghands"
            case .noIP: "eye.slash.fill"
            case .nonprofit: "building.columns.fill"
            case .yourLists: "slider.horizontal.3"
            }
        }
        var short: String {
            switch self {
            case .encrypted: "Encrypted"
            case .malware: "Blocks malware"
            case .ads: "Blocks ads"
            case .adult: "Blocks adult sites"
            case .noIP: "Keeps no IP address"
            case .nonprofit: "Non-profit"
            case .yourLists: "Your own lists"
            }
        }
        /// Each one as the provider states it in its own policy or setup page.
        var words: String {
            switch self {
            case .encrypted: "Encrypted: your Wi-Fi and internet provider can't read or change the names you look up."
            case .malware: "Blocks sites known for malware and phishing."
            case .ads: "Blocks ads and trackers."
            case .adult: "Blocks adult sites, and turns on Safe Search where it can."
            case .noIP: "Doesn't store your IP address with what you look up."
            case .nonprofit: "Run by a non-profit foundation."
            case .yourLists: "Blocks and allows what you set in your provider's account."
            }
        }
    }

    struct Provider: Identifiable, Hashable {
        let id: String, name: String, url: String, servers: [String], benefits: [Benefit]
    }

    static let system = Provider(id: "system", name: "System default", url: "", servers: [], benefits: [])
    static let custom = "custom"
    static let providers: [Provider] = [
        system,
        Provider(id: "quad9", name: "Quad9", url: "https://dns.quad9.net/dns-query",
                 servers: ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"], benefits: [.encrypted, .malware, .noIP, .nonprofit]),
        Provider(id: "cloudflare", name: "Cloudflare", url: "https://cloudflare-dns.com/dns-query",
                 servers: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"], benefits: [.encrypted, .noIP]),
        Provider(id: "cloudflare-security", name: "Cloudflare Malware Blocking", url: "https://security.cloudflare-dns.com/dns-query",
                 servers: ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"], benefits: [.encrypted, .malware, .noIP]),
        Provider(id: "cloudflare-family", name: "Cloudflare for Families", url: "https://family.cloudflare-dns.com/dns-query",
                 servers: ["1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"], benefits: [.encrypted, .malware, .adult, .noIP]),
        Provider(id: "adguard", name: "AdGuard DNS", url: "https://dns.adguard-dns.com/dns-query",
                 servers: ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"], benefits: [.encrypted, .ads]),
        Provider(id: "adguard-family", name: "AdGuard DNS Family Protection", url: "https://family.adguard-dns.com/dns-query",
                 servers: ["94.140.14.15", "94.140.15.16", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"], benefits: [.encrypted, .ads, .adult]),
        Provider(id: "adguard-unfiltered", name: "AdGuard DNS Non-filtering", url: "https://unfiltered.adguard-dns.com/dns-query",
                 servers: ["94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff", "2a10:50c0::2:ff"], benefits: [.encrypted]),
        Provider(id: custom, name: "Your own provider", url: "", servers: [], benefits: [.encrypted, .yourLists]),
    ]

    /// Every profile Deadfall makes has this identifier, so a new one replaces the last.
    static let identifier = "local.deadfall.dns"

    /// A DNS-over-HTTPS address you paste, such as the one NextDNS or Control D shows you: https, a host, nothing else
    /// that could carry a password.
    static func address(_ text: String) -> URL? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.count <= 300, !t.contains(where: \.isWhitespace), let u = URL(string: t), u.scheme == "https",
              let host = u.host(), host.contains("."), u.user == nil, u.password == nil, u.fragment == nil else { return nil }
        return u
    }

    static func profile(name: String, url: String, servers: [String]) -> Data? {
        var dns: [String: Any] = ["DNSProtocol": "HTTPS", "ServerURL": url]
        if !servers.isEmpty { dns["ServerAddresses"] = servers }
        let payload: [String: Any] = [
            "PayloadType": "com.apple.dnsSettings.managed", "PayloadIdentifier": identifier + ".settings", "PayloadUUID": UUID().uuidString,
            "PayloadVersion": 1, "PayloadDisplayName": "\(name) encrypted DNS", "DNSSettings": dns]
        let root: [String: Any] = [
            "PayloadType": "Configuration", "PayloadIdentifier": identifier, "PayloadUUID": UUID().uuidString, "PayloadVersion": 1,
            "PayloadDisplayName": "Encrypted DNS: \(name)", "PayloadOrganization": "Deadfall", "PayloadScope": "System",
            "PayloadDescription": "Sends this Mac's DNS lookups to \(name), encrypted. Made by Deadfall; remove it here any time.",
            "PayloadContent": [payload]]
        return try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
    }

    /// Writes the profile and hands it to macOS, which asks you to approve it in System Settings.
    @MainActor static func install(_ p: Provider, url: String) -> Bool {
        guard let data = profile(name: p.id == custom ? (URL(string: url)?.host() ?? "Your provider") : p.name, url: url, servers: p.servers)
        else { return false }
        // In Deadfall's own folder under a new name each time, never a fixed name in the temporary folder: the Cage's
        // programs may write there, and could slip their own profile in for you to approve.
        let fm = FileManager.default
        for old in (try? fm.contentsOfDirectory(atPath: Paths.support.path)) ?? [] where old.hasPrefix("dns-") && old.hasSuffix(".mobileconfig") {
            try? fm.removeItem(at: Paths.support.appending(path: old))
        }
        let file = Paths.support.appending(path: "dns-\(UUID().uuidString).mobileconfig")
        guard (try? fm.createDirectory(at: Paths.support, withIntermediateDirectories: true)) != nil,
              fm.createFile(atPath: file.path, contents: data, attributes: [.posixPermissions: 0o600]) else { return false }
        UserDefaults.standard.set(url, forKey: chosenKey)
        NSWorkspace.shared.open(file)
        openSettings()
        return true
    }

    /// The address you last chose, to check that the profile macOS installed is the one Deadfall wrote.
    static let chosenKey = "dnsChosen"

    /// Deadfall's profile is in use with an address other than the one you chose: something else's profile under its name.
    static func mismatch(_ using: Setting?, ours: Bool, chosen: String?) -> Bool {
        guard ours, let using, let chosen, !chosen.isEmpty else { return false }
        return using.address != chosen
    }

    @MainActor static func openSettings() {
        if let u = URL(string: "x-apple.systempreferences:com.apple.Profiles-Settings.extension") { NSWorkspace.shared.open(u) }
    }

    static func remove() async -> Bool {
        await runAsAdmin(["/usr/bin/profiles remove -identifier=\(identifier)"], prompt: "Deadfall is removing its encrypted DNS profile.").ok
    }

    /// An encrypted DNS setting macOS has, from a profile or an app.
    struct Setting: Equatable { let name: String, app: String, address: String, on: Bool }

    /// Read from macOS's network settings, which anyone may read. Stand-in classes take only the fields asked for, so
    /// nothing else in the file is decoded.
    static func now(_ path: String = "/Library/Preferences/com.apple.networkextension.plist") -> [Setting] {
        guard let data = FileManager.default.contents(atPath: path),
              let top = (try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])?["$top"] as? [String: Any],
              let u = try? NSKeyedUnarchiver(forReadingFrom: data) else { return [] }
        u.decodingFailurePolicy = .setErrorAndReturn
        u.setClass(NEConfig.self, forClassName: "NEConfiguration")
        u.setClass(NEBundle.self, forClassName: "NEDNSSettingsBundle")
        for c in ["NEDNSSettings", "NEDNSOverHTTPSSettings", "NEDNSOverTLSSettings"] { u.setClass(NEServer.self, forClassName: c) }
        defer { u.finishDecoding() }
        return top.keys.sorted().compactMap { key in
            guard UUID(uuidString: key) != nil, let c = u.decodeObject(of: NEConfig.self, forKey: key), let dns = c.dns else { return nil }
            return Setting(name: c.name ?? "", app: c.app ?? "", address: dns.server?.address ?? "", on: dns.on)
        }
    }

    /// For the self-test: network settings shaped as macOS keeps them, with a VPN beside the DNS settings.
    static func fixture(_ items: [Setting]) -> Data {
        let a = NSKeyedArchiver(requiringSecureCoding: true)
        a.setClassName("NEConfiguration", for: NEConfig.self)
        a.setClassName("NEDNSSettingsBundle", for: NEBundle.self)
        a.setClassName("NEDNSOverHTTPSSettings", for: NEServer.self)
        for s in items {
            a.encode(NEConfig(name: s.name, app: s.app, dns: NEBundle(on: s.on, server: NEServer(address: s.address))), forKey: UUID().uuidString)
        }
        a.encode(NEConfig(name: "Work VPN", app: "", dns: nil), forKey: UUID().uuidString)
        a.encode(7, forKey: "Version")
        a.finishEncoding()
        return a.encodedData
    }

    /// The provider an address belongs to, or nil for one not listed here.
    static func provider(_ address: String) -> Provider? { providers.first { !$0.url.isEmpty && $0.url == address } }

    @objc(DeadfallNEConfig) private final class NEConfig: NSObject, NSSecureCoding {
        static var supportsSecureCoding: Bool { true }
        let name: String?, app: String?, dns: NEBundle?
        init(name: String, app: String, dns: NEBundle?) { (self.name, self.app, self.dns) = (name, app, dns) }
        init?(coder: NSCoder) {
            name = coder.decodeObject(of: NSString.self, forKey: "Name") as String?
            app = coder.decodeObject(of: NSString.self, forKey: "ApplicationName") as String?
            dns = coder.decodeObject(of: NEBundle.self, forKey: "DNSSettings")
        }
        func encode(with coder: NSCoder) {
            coder.encode(name, forKey: "Name"); coder.encode(app, forKey: "ApplicationName"); coder.encode(dns, forKey: "DNSSettings")
        }
    }

    @objc(DeadfallNEBundle) private final class NEBundle: NSObject, NSSecureCoding {
        static var supportsSecureCoding: Bool { true }
        let on: Bool, server: NEServer?
        init(on: Bool, server: NEServer) { (self.on, self.server) = (on, server) }
        init?(coder: NSCoder) {
            on = coder.decodeBool(forKey: "Enabled")
            server = coder.decodeObject(of: NEServer.self, forKey: "Settings")
        }
        func encode(with coder: NSCoder) { coder.encode(on, forKey: "Enabled"); coder.encode(server, forKey: "Settings") }
    }

    @objc(DeadfallNEServer) private final class NEServer: NSObject, NSSecureCoding {
        static var supportsSecureCoding: Bool { true }
        let address: String?
        init(address: String) { self.address = address }
        init?(coder: NSCoder) {
            address = (coder.decodeObject(of: NSURL.self, forKey: "ServerURL") as URL?)?.absoluteString
                ?? (coder.decodeObject(of: NSString.self, forKey: "ServerName") as String?).map { "tls://" + $0 }
        }
        func encode(with coder: NSCoder) { coder.encode(address.flatMap(URL.init(string:)), forKey: "ServerURL") }
    }
}

/// The Network page's Encrypted DNS tab: pick a provider, and macOS installs it once you approve.
struct EncryptedDNSPage<Picker: View>: View {
    let picker: Picker
    @State private var settings: [EncryptedDNS.Setting] = []
    @State private var choice = "quad9"
    @State private var typed = ""
    @State private var working = false
    @State private var note: String?

    private var using: EncryptedDNS.Setting? { settings.first(where: \.on) }
    private var ours: Bool { using.map { $0.name.contains("encrypted DNS") || $0.name.hasPrefix("Encrypted DNS:") } ?? false }
    private var usingID: String { using.map { EncryptedDNS.provider($0.address)?.id ?? EncryptedDNS.custom } ?? "system" }
    private var chosen: EncryptedDNS.Provider { EncryptedDNS.providers.first { $0.id == choice } ?? EncryptedDNS.system }

    var body: some View {
        Page(title: using == nil ? "Your DNS lookups travel unencrypted." : "Your DNS lookups are encrypted.",
             subtitle: "Every site you open starts with a lookup of its name. Encrypted DNS keeps your Wi-Fi and internet provider from reading or changing those lookups, and some providers block dangerous sites before they load.") {
            picker
            Text(status).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Ledger {
                ForEach(EncryptedDNS.providers) { p in row(p) }
            }
            legend
            HStack(spacing: 10) {
                Button(action: apply) { Text(actionTitle) }.buttonStyle(.inked).disabled(!canApply || working)
                Button("Check again") { settings = EncryptedDNS.now() }.buttonStyle(.outlined)
                if ours { Button("Open Device Management") { EncryptedDNS.openSettings() }.buttonStyle(.outlined) }
            }
            if EncryptedDNS.mismatch(using, ours: ours, chosen: UserDefaults.standard.string(forKey: EncryptedDNS.chosenKey)) {
                Label("The profile in use sends your lookups to \(using?.address ?? "another address"), not the provider you chose. Remove it in Device Management unless you set that up yourself.",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Palette.rust).fixedSize(horizontal: false, vertical: true)
            }
            if let note { Text(note).fixedSize(horizontal: false, vertical: true) }
            Text("macOS asks you to approve the profile in System Settings › General › Device Management, and you can remove it there any time. A VPN, iCloud Private Relay or a DNS app can use its own DNS instead. Deadfall never sees your lookups.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .onAppear {
            settings = EncryptedDNS.now()
            if usingID != "system" { choice = usingID }
            if usingID == EncryptedDNS.custom, let a = using?.address, a.hasPrefix("https://") { typed = a }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in settings = EncryptedDNS.now() }
    }

    private var status: String {
        if let u = using {
            let who = EncryptedDNS.provider(u.address)?.name ?? (u.name.isEmpty ? u.address : u.name)
            return "In use now: \(who)" + (ours ? ", from Deadfall's profile." : u.app.isEmpty ? "." : ", set up by \(u.app).")
        }
        let off = settings.map { $0.name.isEmpty ? $0.app : $0.name }.filter { !$0.isEmpty }
        return off.isEmpty ? "In use now: your network's regular DNS." : "In use now: your network's regular DNS. Set up but turned off: \(ListFormatter.localizedString(byJoining: off))."
    }

    private var actionTitle: String {
        choice == "system" ? "Go back to regular DNS" : "Use \(choice == EncryptedDNS.custom ? "this provider" : chosen.name)"
    }

    private var canApply: Bool {
        switch choice {
        case "system": ours                                    // only Deadfall's own profile is Deadfall's to remove
        case EncryptedDNS.custom: EncryptedDNS.address(typed) != nil && using?.address != EncryptedDNS.address(typed)?.absoluteString
        default: usingID != choice
        }
    }

    private func apply() {
        SettingsLock.shared.guarded("change your DNS") {
            working = true
            defer { working = false }
            if choice == "system" {
                note = await EncryptedDNS.remove() ? nil : "Deadfall couldn't remove its profile. Remove “Encrypted DNS” in System Settings › General › Device Management."
                settings = EncryptedDNS.now()
                return
            }
            let url = choice == EncryptedDNS.custom ? EncryptedDNS.address(typed)?.absoluteString ?? "" : chosen.url
            note = EncryptedDNS.install(chosen, url: url)
                ? "Approve “Encrypted DNS” in System Settings › General › Device Management: double-click it, then Install. It replaces any profile Deadfall made before."
                : "Deadfall couldn't write the profile."
        }
    }

    private func row(_ p: EncryptedDNS.Provider) -> some View {
        let picked = choice == p.id
        return VStack(alignment: .leading, spacing: 8) {
            Button { choice = p.id } label: {
                HStack(spacing: 14) {
                    Image(systemName: picked ? "largecircle.fill.circle" : "circle")
                        .font(.title3).foregroundStyle(picked ? Palette.ink : .secondary)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(p.name).font(.headline)
                            if usingID == p.id {
                                Text("In use").font(.caption.weight(.semibold)).padding(.horizontal, 7).padding(.vertical, 2)
                                    .overlay(Capsule().stroke(Palette.ink, lineWidth: 1))
                            }
                        }
                        Text(p.id == "system" ? "Regular DNS, from your network" : "DNS-over-HTTPS").foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 12)
                    // One column per benefit, so each icon sits in the same place on every row
                    HStack(spacing: 12) {
                        ForEach(EncryptedDNS.Benefit.allCases) { b in
                            if p.benefits.contains(b) {
                                Image(systemName: b.symbol).frame(width: 20).help(b.words).accessibilityLabel(b.short)
                            } else {
                                Color.clear.frame(width: 20, height: 1).accessibilityHidden(true)
                            }
                        }
                    }
                    .foregroundStyle(Palette.slateInk)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(picked ? .isSelected : [])
            if p.id == EncryptedDNS.custom && picked {
                TextField("Your provider's DNS-over-HTTPS address, such as NextDNS's", text: $typed)
                    .textFieldStyle(.roundedBorder).padding(.leading, 34)
                if !typed.isEmpty && EncryptedDNS.address(typed) == nil {
                    Text("Paste the whole address, starting https://").font(.caption).foregroundStyle(Palette.rust).padding(.leading, 34)
                }
            }
        }
        .padding(.vertical, 11)
    }

    /// What the icons mean; each also says it when you point at it.
    private var legend: some View {
        ViewThatFits {
            HStack(spacing: 16) { legendItems }
            VStack(alignment: .leading, spacing: 6) { legendItems }
        }
        .font(.caption).foregroundStyle(.secondary)
    }

    private var legendItems: some View {
        ForEach(EncryptedDNS.Benefit.allCases) { b in
            Label(b.short, systemImage: b.symbol).help(b.words)
        }
    }
}
