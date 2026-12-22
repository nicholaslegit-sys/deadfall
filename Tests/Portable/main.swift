import Foundation

let complete = ScanCoverage()
let partial = ScanCoverage(unavailableYARA: true)
precondition(!complete.incomplete && complete.notes.isEmpty)
precondition(ScanCoverage.result(threats: 0, files: 3, coverage: nil) == "Coverage unknown")
precondition(ScanCoverage.result(threats: 1, files: 3, coverage: partial) == "1 threat detected")
precondition(ScanCoverage.result(threats: 0, files: 3, coverage: partial) == "Scan incomplete")
precondition(ScanCoverage.result(threats: 0, files: 0, coverage: complete) == "No eligible files")
precondition(ScanCoverage.result(threats: 0, files: 3, coverage: complete) == "No threats detected")
for item in [partial, ScanCoverage(unavailableClam: true), ScanCoverage(accessErrors: 1),
             ScanCoverage(missedYARA: 1), ScanCoverage(missedClam: 1)] {
    let copy = try JSONDecoder().decode(ScanCoverage.self, from: JSONEncoder().encode(item))
    precondition(copy == item && copy.incomplete && copy.notes.count == 1)
}
let limited = ScanCoverage(cloud: 1, large: 2, hashOnly: 3)
precondition(limited.notes.count == 3 && !limited.incomplete)
precondition(MonitorMode(response: "ask", learning: true) == .learning)
precondition(MonitorMode(response: "end", learning: true) == .learning)
precondition(MonitorMode(response: "askThenEnd", learning: false) == .timed)
precondition(MonitorMode(response: "alert", learning: false) == .alert)
precondition(MonitorMode(response: nil, learning: false) == .unknown)
print("Coverage and response mode checks passed.")

let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
let fm = FileManager.default
try fm.createDirectory(at: root, withIntermediateDirectories: false)
defer { try? fm.removeItem(at: root) }
let package = root.appendingPathComponent("package.json")
let fixture = #"{"scripts":{"prepare":"private contents"},"dependencies":{"dep":"*"}}"#
try Data(fixture.utf8).write(to: package)
let report = ProjectReview.review(root)
precondition(report.checked == 1 && report.warnings.count == 2 && !report.warnings.joined().contains("private contents"))
precondition(ProjectReview.inspect(".mcp.json", #"{"mcpServers":{"test":{}}}"#).count == 1)
precondition(ProjectReview.inspect(".vscode/tasks.json", #"{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}"#).count == 1)
precondition(ProjectReview.inspect("requirements.txt", "abc==1.0\n# note").isEmpty)
precondition(!ProjectReview.inspect("requirements.txt", "abc").isEmpty)
precondition(!ProjectReview.inspect("package.json", "{").isEmpty)
let link = root.appendingPathComponent(".mcp.json")
try fm.createSymbolicLink(at: link, withDestinationURL: package)
precondition(ProjectReview.review(root).checked == 1)
let read: (URL) -> String? = { try? String(contentsOf: $0, encoding: .utf8) }
let restored = try RecoveryCopy.restore(package, into: root, hash: read)
precondition(read(restored) == fixture && read(package) == fixture && restored != package)
do {
    _ = try RecoveryCopy.restore(link, into: root, hash: read)
    fatalError("Restored a link")
} catch RecoveryCopy.Failure.invalidFile {}
let before = try fm.contentsOfDirectory(atPath: root.path).sorted()
do {
    _ = try RecoveryCopy.restore(package, into: root) { $0 == package ? "A" : "B" }
    fatalError("Mismatched copy")
} catch RecoveryCopy.Failure.mismatch {}
let after = try fm.contentsOfDirectory(atPath: root.path).sorted()
precondition(before == after)
let now = Date()
let matches = ActivityReview.nearby(path: "/app", time: now, signals: [
    .init(path: "/other", time: now, label: "unrelated"),
    .init(path: "/app", time: now.addingTimeInterval(121), label: "late"),
    .init(path: "/app", time: now.addingTimeInterval(-120), label: "matched"),
    .init(path: "/app", time: now, label: "matched")
])
precondition(matches == ["matched"])
print("Project, recovery and event correlation checks passed.")
precondition(FilterPolicy.address("203.0.113.10") == "203.0.113.10")
precondition(FilterPolicy.address("2001:0db8::1") == "2001:db8::1")
precondition(FilterPolicy.address("::ffff:203.0.113.10") == "203.0.113.10")
for invalid in ["", "localhost", "203.0.113.1/24", "example.org", "127.0.0.1\u{0}x", "1.2.3.999"] {
    precondition(FilterPolicy.address(invalid) == nil)
}
print("IP policy checks passed.")
let stats = DrillMetrics(detected: 2, blocked: 1, missed: 1, skipped: 10)
precondition(stats.attempted == 4 && stats.observedPercent == 75)
precondition(DrillMetrics(detected: 0, blocked: 0, missed: 0, skipped: 14).observedPercent == nil)
precondition(DrillMetrics.milliseconds([], percentile: 99) == nil)
precondition(DrillMetrics.milliseconds([-1, 3, 1, 2], percentile: 50) == 2)
precondition(DrillMetrics.milliseconds(Array(1...100), percentile: 95) == 95)
precondition(DrillMetrics.milliseconds(Array(1...100), percentile: 99) == 99)
print("Drill metrics checks passed.")
let checksum = String(repeating: "ab", count: 32)
let attestation = #"[{"verificationResult":{"statement":{"subject":[{"name":"out/Deadfall-1.2.3.pkg","digest":{"sha256":"\#(checksum)"}}]}}}]"#
precondition(ReleasePolicy.matches(attestation, name: "Deadfall-1.2.3.pkg", sha256: checksum))
precondition(!ReleasePolicy.matches(attestation, name: "Deadfall-1.2.4.pkg", sha256: checksum))
precondition(!ReleasePolicy.matches(attestation, name: "Deadfall-1.2.3.pkg", sha256: String(repeating: "b", count: 64)))
precondition(!ReleasePolicy.matches("[]", name: "Deadfall-1.2.3.pkg", sha256: checksum))
print("Verified package binding checks passed.")
let policy: [String: Any] = ["applications": ["org.example.App"], "blocked": ["2001:db8::1"],
                             "lockUntil": now.timeIntervalSince1970]
precondition(FilterPolicy.deny(host: nil, identifiers: ["org.example.App"], policy: policy, now: now))
precondition(FilterPolicy.deny(host: "2001:db8:0::1", identifiers: [], policy: policy, now: now))
precondition(!FilterPolicy.deny(host: nil, identifiers: ["org.example.App2"], policy: policy, now: now))
precondition(FilterPolicy.deny(host: nil, identifiers: [], policy: policy, now: now.addingTimeInterval(-1)))
precondition(!FilterPolicy.deny(host: nil, identifiers: [], policy: policy, now: now.addingTimeInterval(1)))
print("Application filter and timed lockdown checks passed.")

// This fixture exercises vault selection and copy semantics with a test authenticator.
// The Mac build uses AES-GCM and a device-only secret in Keychain.
let vault = DocumentVault(directory: root.appendingPathComponent("vault"),
    identifier: { $0 == package.path ? "one" : "other" },
    seal: { data, path in Data(path.utf8) + data },
    unseal: { data, path in
        guard data.starts(with: Data(path.utf8)) else { throw DocumentVault.Fault.integrity }
        return Data(data.dropFirst(path.utf8.count))
    })
try vault.enroll(package)
do { try vault.enroll(package); fatalError("Replaced backup") } catch DocumentVault.Fault.duplicate {}
do { try vault.enroll(link); fatalError("Enrolled a symlink") } catch DocumentVault.Fault.file {}
try Data("new version".utf8).write(to: package)
let incidentID = UUID()
let batch = vault.recover([package.path, package.path, link.path], incident: incidentID)
precondition(batch.restored == 1 && batch.failed == 0 && read(package) == "new version")
precondition(read(batch.folder!.appendingPathComponent("one/package.json")) == fixture)
// Again for the same catch (Deadfall reopened): the copy already there counts, and is never written over.
precondition(vault.recover([package.path], incident: incidentID).restored == 1)
let copy = batch.folder!.appendingPathComponent("one/package.json")
try Data("changed since".utf8).write(to: copy)
let again = vault.recover([package.path], incident: incidentID)
precondition(again.restored == 0 && again.failed == 1 && again.missed == [package.path] && read(copy) == "changed since")
try Data("wrong document".utf8).write(to: vault.item(package.path))
let rejected = vault.recover([package.path], incident: UUID())
precondition(rejected.restored == 0 && rejected.failed == 1 && rejected.folder == nil)
print("Vault enrollment, selection, verification and non-overwrite checks passed.")
let diff = ChangeReview.changes(from: ["a": "1", "b": "2"], to: ["a": "3", "c": "1"])
precondition(diff == ["Changed a", "Removed b", "Added c"])
let sampleMarker = String(repeating: "z", count: 24)
let project = root.appendingPathComponent("project")
try fm.createDirectory(at: project, withIntermediateDirectories: false)
let config = project.appendingPathComponent(".mcp.json")
let contents = #"{"mcpServers":{"a":{"url":"http://localhost","headers":{"token":"\#(sampleMarker)"}}},"permissions":{"defaultMode":"bypassPermissions"}}"#
try Data(contents.utf8).write(to: config)
let monitorReport = ProjectReview.review(project)
precondition(monitorReport.warnings.contains { $0.contains("embedded credential") })
precondition(monitorReport.warnings.contains { $0.contains("without individual approval") })
precondition(monitorReport.warnings.contains { $0.contains("HTTPS") })
precondition(!monitorReport.warnings.joined().contains(sampleMarker))
precondition(!ChangeReview.credentialWarning(#"{"api_key":"$ENVIRONMENT_VARIABLE"}"#))
precondition(ChangeReview.scam("Complete this CAPTCHA then paste in Terminal") != nil)
precondition(ChangeReview.scam("Please send us your Apple ID password") != nil)
precondition(ChangeReview.scam("Never share your verification code") == nil)
precondition(ChangeReview.scam("G-123456 is your Google verification code. Don\u{2019}t share your code with anyone.") == nil)
precondition(ChangeReview.scam("Your verification code is 482913. Acme will never ask you to share your code.") == nil)
precondition(ChangeReview.scam("Reply with your verification code to keep your account") != nil)
precondition(ChangeReview.scam("Support: send us your seed phrase now. Without it your account will never be restored.") != nil)
precondition(DocumentVault.hit(written: ["/u/Documents/report.pdf.locked"], enrolled: ["/u/Documents/report.pdf", "/u/Desktop/a.txt"]) == ["/u/Documents/report.pdf"])
precondition(DocumentVault.hit(written: ["/u/Downloads/x.locked"], enrolled: ["/u/Documents/report.pdf"]).isEmpty)
let previous = ExtensionState(permissions: ["storage"], author: "a", updateSource: "site", enabled: false)
let revised = ExtensionState(permissions: ["storage", "cookies"], author: "b", updateSource: "other", enabled: true)
precondition(revised.changes(since: previous).count == 4 && revised.changes(since: revised).isEmpty)
let asset = URL(string: "https://github.com/YARAHQ/yara-forge/releases/download/v1/yara-forge-rules-core.zip")!
precondition(ChangeReview.acceptsRuleAsset(asset, digest: "sha256:" + checksum, actual: checksum))
precondition(!ChangeReview.acceptsRuleAsset(asset, digest: "sha256:" + checksum, actual: "1234"))
precondition(!ChangeReview.acceptsRuleAsset(URL(string: "https://example.org/")!, digest: "sha256:" + checksum, actual: checksum))
let sri = "sha512-" + Data(repeating: 12, count: 64).base64EncodedString()
let lock = Data(#"{"packages":{"node_modules/example":{"integrity":"\#(sri)"}}}"#.utf8)
precondition(ChangeReview.packageMatches(lock: lock, integrity: sri) == ["node_modules/example"])
precondition(ChangeReview.packageMatches(lock: lock, integrity: "sha512-bad").isEmpty)
print("Project change, metadata, scam and supply-chain checks passed.")
let cases: [ActivityTimeline.Event] = [
    .init(id: "sensitive1", date: now, path: "/private/a", title: "secret", category: .credentials, outcome: .alert, related: ["/private/b"]),
    .init(id: "sensitive2", date: now.addingTimeInterval(-120), path: "/private/b", title: "sensitive", category: .transfer, outcome: .ended),
    .init(id: "sensitive3", date: now.addingTimeInterval(-121), path: "/private/a", title: "hidden", category: .startup, outcome: .frozen),
    .init(id: "sensitive4", date: now, path: "/private/b", title: "192.0.2.22", category: .connection, outcome: .observed),
    .init(id: "sensitive5", date: now, path: "/other/app", title: "unrelated", category: .tampering, outcome: .alert)
]
let context = ActivityTimeline.context(for: cases[0], among: cases)
precondition(context.categories == [.credentials, .transfer] && context.network && context.previous == 1 && context.highPriority)
precondition(!ActivityTimeline.context(for: cases[4], among: cases).highPriority)
let export = try ActivityTimeline.report(cases)
let redacted = String(decoding: export, as: UTF8.self)
for secret in ["sensitive", "private", "secret", "192.0.2.22", "unrelated", "/other/app"] { precondition(!redacted.contains(secret)) }
let events = try JSONSerialization.jsonObject(with: export) as! [[String: Any]]
precondition(events.count == cases.count && events.first?["minute"] as? Int == 0)
print("Timeline correlation and report redaction checks passed.")
let mountPath = "/Volumes/Test"
var drive: [String: Any] = ["MountPoint": mountPath, "BusProtocol": "USB", "Internal": false, "DeviceIdentifier": "disk9s1"]
precondition(USBVolume(path: mountPath, properties: drive)?.device == "disk9s1")
precondition(USBVolume(path: "/Volumes/Different", properties: drive) == nil)
drive["Internal"] = true
precondition(USBVolume(path: mountPath, properties: drive) == nil)
drive["Internal"] = false
drive["BusProtocol"] = "Disk Image"
precondition(USBVolume(path: mountPath, properties: drive) == nil)
precondition(DecoyProfile.suggested(development: true, wallets: false).groups.contains("Developer keys"))
precondition(DecoyProfile.suggested(development: false, wallets: true) == .wallet)
precondition(DecoyProfile.suggested(development: true, wallets: true) == .all)
print("USB mount policy and decoy profile checks passed.")
