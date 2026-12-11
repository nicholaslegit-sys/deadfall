import Foundation

/// Settings › About › Check for tampering: is the Deadfall on this Mac the one that was released, untouched?
///
/// Three things on this Mac: its signature still seals every file in it, only root can change those files, and the
/// helper installed as root is the one it carries. Then one against GitHub: the code hash published with this version's
/// release. The code hash covers the program, its Info.plist and the seal over every other file, so the same hash means
/// the same files.
// Limit: whatever has your administrator password can change this check along with the app. The Terminal check in
// docs/install.md runs without Deadfall, from Apple's own codesign.
enum Integrity {
    struct Result: Identifiable, Equatable {
        let ok: Bool
        let what: String
        var id: String { what }
    }

    nonisolated static func local(app: URL = Bundle.main.bundleURL, helper: String = Paths.daemonBinary,
                                  bundledHelper: URL? = Bundle.main.url(forResource: "deadfalld", withExtension: nil)) -> [Result] {
        var out = [signature(app)]
        let loose = writable(app)
        out.append(Result(ok: loose.isEmpty, what: loose.isEmpty ? "Only an administrator can change its files."
            : "\(loose.count == 1 ? "One file" : "\(loose.count) files") in it can be changed without your password, such as \(loose[0])."))
        if FileManager.default.fileExists(atPath: helper) {
            let installed = Analysis.inspect(URL(fileURLWithPath: helper), deep: true).cdhash
            let same = installed != nil && installed == bundledHelper.flatMap { Analysis.inspect($0, deep: true).cdhash }
            let locked = writable(URL(fileURLWithPath: helper)).isEmpty
            out.append(Result(ok: same && locked, what: !same ? "The helper installed as root isn't the one this app carries. Turn protection off and on to reinstall it."
                : locked ? "The helper installed as root is the one this app carries, and only an administrator can change it."
                : "The helper installed as root can be changed without your password."))
        }
        return out
    }

    /// Whether its signature is Deadfall's and still matches every file inside it.
    nonisolated static func signature(_ app: URL) -> Result {
        let code = Analysis.inspect(app, deep: true)
        switch code.signer {
        case .broken(let why): return Result(ok: false, what: "Its signature no longer matches its files (\(why)). Something changed the app after it was built.")
        case .unsigned: return Result(ok: false, what: "It isn't signed, so nothing vouches for its files.")
        default:
            return code.identifier == "local.deadfall.app" ? Result(ok: true, what: "Its signature matches every file inside it.")
                : Result(ok: false, what: "It's signed as \(code.identifier ?? "something else"), not as Deadfall.")
        }
    }

    /// What in `url` someone other than an administrator could change: anything not owned by root, or writable by others.
    nonisolated static func writable(_ url: URL) -> [String] {
        var paths = [url.path]
        if let e = FileManager.default.enumerator(atPath: url.path) { while let p = e.nextObject() as? String { paths.append(url.path + "/" + p) } }
        return paths.filter { p in
            var st = stat()
            if let acl = acl_get_link_np(p, ACL_TYPE_EXTENDED) { acl_free(UnsafeMutableRawPointer(acl)); return true }    // an access list can let others write
            return lstat(p, &st) != 0 || st.st_uid != 0 || st.st_mode & 0o022 != 0
        }.map { $0 == url.path ? url.lastPathComponent : String($0.dropFirst(url.path.count + 1)) }
    }

    /// This app's code hash against the one published with this version's release, which the release workflow reads off
    /// the app it built. Whoever controls the release controls both, so this says "the release on GitHub", nothing more.
    nonisolated static func release(version: String = Telemetry.version, app: URL = Bundle.main.bundleURL,
                                    from base: URL = Diagnostics.home.appending(path: "releases/download")) async -> Result {
        let mine = Analysis.inspect(app, deep: true)
        if case .broken = mine.signer { return Result(ok: false, what: "Its signature is broken, so there's nothing to compare.") }
        do {
            let (data, r) = try await Telemetry.session.data(for: Telemetry.request(base.appending(path: "v\(version)/Deadfall-\(version).cdhash")))
            let published = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard (r as? HTTPURLResponse).map({ $0.statusCode == 200 }) ?? true, published.range(of: "^[0-9a-f]{40}$", options: .regularExpression) != nil else {
                return Result(ok: false, what: "GitHub has no \(version) release to compare with. A build made on this Mac has none.")
            }
            return published == mine.cdhash
                ? Result(ok: true, what: "It's identical to the \(version) release on GitHub: the same code hash, which covers every file in it.")
                : Result(ok: false, what: "It isn't the \(version) release on GitHub. If you built it yourself, that's expected; otherwise reinstall it from the release.")
        } catch {
            return Result(ok: false, what: "Couldn't reach the release on GitHub (\(error.localizedDescription)). The checks above still stand.")
        }
    }
}
