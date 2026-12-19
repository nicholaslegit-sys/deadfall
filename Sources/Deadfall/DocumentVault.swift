import Foundation
#if os(macOS) && !PORTABLE_TESTS
import CryptoKit
import Security
import Observation
import AppKit
#elseif os(Linux)
import Glibc
#endif

/// One explicitly enrolled known-good version per file. An incident can only select an
/// existing encrypted backup. It cannot cause an arbitrary file to be opened or replaced.
struct DocumentVault {
    let directory: URL
    let identifier: (String) -> String
    let seal: (Data, String) throws -> Data
    let unseal: (Data, String) throws -> Data
    static let maximum = 64 * 1024 * 1024
    static let capacity = 512 * 1024 * 1024

    enum Fault: LocalizedError {
        case file, capacity, key, integrity, duplicate
        var errorDescription: String? {
            switch self {
            case .file: return "Select a regular, non-executable document of up to 64 MiB."
            case .capacity: return "The 512 MiB local vault is full."
            case .key: return "The recovery key is unavailable in your login keychain."
            case .integrity: return "The backup or restored copy could not be verified."
            case .duplicate: return "This document already has a protected version."
            }
        }
    }

    private func load(_ file: URL, backup: Bool) throws -> Data {
        let fd = open(file.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Fault.file }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG,
              backup || st.st_mode & 0o111 == 0, st.st_size > 0,
              st.st_size <= Self.maximum + (backup ? 256 : 0),
              let bytes = try handle.read(upToCount: Int(st.st_size) + 1),
              bytes.count == st.st_size else { throw Fault.file }
        return bytes
    }

    private func ensurePrivate(_ folder: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var st = stat()
        guard lstat(folder.path, &st) == 0, st.st_mode & S_IFMT == S_IFDIR, st.st_uid == getuid(),
              st.st_mode & 0o077 == 0 else { throw Fault.integrity }
    }

    func item(_ path: String) -> URL {
        directory.appendingPathComponent(identifier(path) + ".dfbackup")
    }

    func enroll(_ file: URL) throws {
        let path = file.standardizedFileURL.path
        let target = item(path)
        try ensurePrivate(directory)
        let fm = FileManager.default
        guard !fm.fileExists(atPath: target.path) else { throw Fault.duplicate }
        let data = try load(file, backup: false)
        let bytes = try seal(data, path)
        let used = try fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.fileSizeKey])
            .filter { $0.pathExtension == "dfbackup" }
            .reduce(0) { try $0 + ($1.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0) }
        guard used <= Self.capacity - bytes.count else { throw Fault.capacity }
        try bytes.write(to: target, options: .withoutOverwriting)
        do {
            guard try unseal(load(target, backup: true), path) == data else { throw Fault.integrity }
        } catch {
            _ = unlink(target.path)
            throw error
        }
    }

    func recover(_ paths: [String], incident: UUID) -> (folder: URL?, restored: Int, failed: Int, missed: [String]) {
        let destination = directory.appendingPathComponent("Recovered-" + incident.uuidString)
        var restored = 0, failed = 0, missed = [String]()
        for path in Set(paths) where path.hasPrefix("/") && !path.utf8.contains(0) {
            let source = item(path)
            guard FileManager.default.fileExists(atPath: source.path) else { continue }
            do {
                try ensurePrivate(directory)
                let data = try unseal(load(source, backup: true), path)
                try ensurePrivate(destination)
                let slot = destination.appendingPathComponent(identifier(path))
                try ensurePrivate(slot)
                let name = (path as NSString).lastPathComponent
                guard !["", ".", "..", "/"].contains(name) else { throw Fault.file }
                let copy = slot.appendingPathComponent(name)
                // Already recovered for this catch (Deadfall reopened since): that copy counts, nothing is written twice.
                if (try? load(copy, backup: false)) != data { try data.write(to: copy, options: .withoutOverwriting) }
                guard try load(copy, backup: false) == data else { throw Fault.integrity }
                restored += 1
            } catch { failed += 1; missed.append(path) }
        }
        return (restored == 0 ? nil : destination, restored, failed, missed)
    }
}

extension DocumentVault {
    /// The protected documents a ransomware catch reached: those in a folder it wrote in. By folder, as ransomware writes
    /// report.pdf.locked and deletes report.pdf, or renames it to a random name, and the catch lists only what it wrote.
    /// Recovery only adds copies to a new folder, so an untouched document costs nothing.
    static func hit(written: [String], enrolled: [String]) -> [String] {
        let dirs = Set(written.map { ($0 as NSString).deletingLastPathComponent })
        return enrolled.filter { dirs.contains(($0 as NSString).deletingLastPathComponent) }
    }
}

#if os(macOS) && !PORTABLE_TESTS
extension DocumentVault {
    static var location: URL { Paths.support.appendingPathComponent("DocumentVault") }

    /// Never replace a key, even if a locked keychain makes the original inaccessible.
    static func live(create: Bool) throws -> DocumentVault {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: "local.deadfall.recovery",
                                    kSecAttrAccount as String: "documents-v1"]
        var lookup = query, raw: CFTypeRef?
        lookup[kSecReturnData as String] = true
        let status = SecItemCopyMatching(lookup as CFDictionary, &raw)
        let key: SymmetricKey
        if status == errSecSuccess, let data = raw as? Data, data.count == 32 {
            key = SymmetricKey(data: data)
        } else if status == errSecItemNotFound && create {
            key = SymmetricKey(size: .bits256)
            var entry = query
            entry[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
            entry[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard SecItemAdd(entry as CFDictionary, nil) == errSecSuccess else { throw Fault.key }
        } else { throw Fault.key }
        return DocumentVault(directory: location, identifier: { hex(SHA256.hash(data: Data($0.utf8))) },
            seal: { data, path in
                guard let bytes = try AES.GCM.seal(data, using: key, authenticating: Data(path.utf8)).combined else { throw Fault.integrity }
                return bytes
            }, unseal: { data, path in
                try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key, authenticating: Data(path.utf8))
            })
    }
}

@MainActor @Observable
final class RecoveryMonitor {
    private(set) var busy = false
    private(set) var message = ""
    private(set) var recovered: URL?
    private var pending = [Incident]()
    /// When each document was last recovered automatically: one attack makes a catch every few files it encrypts, and
    /// each would otherwise write every document again.
    private var lastRecovered = [String: Date]()
    private(set) var enrolled = UserDefaults.standard.stringArray(forKey: "protectedDocuments") ?? []
    var automatic = UserDefaults.standard.bool(forKey: "automaticRecovery") {
        didSet { UserDefaults.standard.set(automatic, forKey: "automaticRecovery") }
    }

    func choose() async {
        guard !busy, await SettingsLock.shared.unlock("protect documents") else { return }
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.resolvesAliases = false
        panel.prompt = "Save verified versions"
        guard panel.runModal() == .OK else { return }
        let home = Paths.home.path + "/"
        let folders = ["Desktop/", "Documents/", "Pictures/", "Movies/", "Music/", "Library/Mobile Documents/com~apple~CloudDocs/"]
        let files = panel.urls
        busy = true
        defer { busy = false; drain() }
        var saved = 0
        var problem: String?
        for file in files {
            guard folders.contains(where: { file.path.hasPrefix(home + $0) }) else {
                problem = "Choose documents in a folder monitored by the ransomware guard."
                continue
            }
            do {
                try await Task.detached { try DocumentVault.live(create: true).enroll(file) }.value
                enrolled.append(file.standardizedFileURL.path)
                UserDefaults.standard.set(enrolled, forKey: "protectedDocuments")
                saved += 1
            } catch DocumentVault.Fault.duplicate where !enrolled.contains(file.standardizedFileURL.path) {
                // A saved version this list lost (a quit mid-save, reset preferences): list it, so it can be recovered or removed.
                enrolled.append(file.standardizedFileURL.path)
                UserDefaults.standard.set(enrolled, forKey: "protectedDocuments")
                problem = "\(file.lastPathComponent) already had a saved version. Remove it to save the current one."
            } catch { problem = error.localizedDescription }
        }
        message = "Saved \(saved) of \(files.count) documents. " + (problem ?? "")
    }

    /// Stops protecting a document and deletes its saved version: to save a newer one, or to make room in a full vault.
    func remove(_ path: String) async {
        guard !busy, await SettingsLock.shared.unlock("stop protecting a document") else { return }
        try? FileManager.default.removeItem(at: DocumentVault.location.appendingPathComponent(hex(SHA256.hash(data: Data(path.utf8))) + ".dfbackup"))
        enrolled.removeAll { $0 == path }
        UserDefaults.standard.set(enrolled, forKey: "protectedDocuments")
        message = "Stopped protecting \((path as NSString).lastPathComponent). Choose it again to save its current version."
    }

    func caught(_ incident: Incident) {
        guard automatic, !enrolled.isEmpty, incident.rule == "ransomware",
              UUID(uuidString: incident.id) != nil else { return }
        pending.append(incident)
        drain()
    }

    func restore(_ path: String) {
        guard !busy else { return }
        perform([path], id: UUID())
    }

    private func drain() {
        guard !busy else { return }
        while !pending.isEmpty {
            let incident = pending.removeFirst()
            let paths = DocumentVault.hit(written: incident.affected ?? [incident.target], enrolled: enrolled)
                .filter { (lastRecovered[$0] ?? .distantPast) < Date().addingTimeInterval(-3600) }
            if automatic, !paths.isEmpty, let id = UUID(uuidString: incident.id) {
                for p in paths { lastRecovered[p] = Date() }
                perform(Array(paths), id: id)
                break
            }
        }
    }

    private func perform(_ paths: [String], id: UUID) {
        busy = true
        Task {
            defer { busy = false; drain() }
            do {
                let result = try await Task.detached {
                    try DocumentVault.live(create: false).recover(paths, incident: id)
                }.value
                recovered = result.folder
                for p in result.missed { lastRecovered[p] = nil }     // the next catch tries again, into its own folder
                message = "Recovered \(result.restored) of \(paths.count) protected documents. Originals were left in place."
                if result.restored < paths.count { message += " Check backup availability and integrity." }
            } catch {
                message = error.localizedDescription
                for p in paths { lastRecovered[p] = nil }       // couldn't (a locked keychain): the next catch tries again
            }
            notify("Document recovery", message)
        }
    }
}
#endif
