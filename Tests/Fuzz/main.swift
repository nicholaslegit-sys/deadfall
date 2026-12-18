import Foundation

// Feeds libFuzzer's bytes to every parser that reads text from outside the app: update attestations,
// lockfiles, project files, addresses typed into the filter, and pages checked for scams.
// scripts/fuzz.sh builds and runs it (Linux, swift.org toolchain).
@_cdecl("LLVMFuzzerTestOneInput")
public func LLVMFuzzerTestOneInput(_ start: UnsafeRawPointer, _ count: Int) -> CInt {
    let data = Data(bytes: start, count: count)
    let text = String(decoding: data, as: UTF8.self)

    if let address = FilterPolicy.address(text) {
        precondition(FilterPolicy.address(address) == address, "an address doesn't survive a second pass")
    }
    let digest = String(repeating: "0", count: 64)
    if ReleasePolicy.matches(text, name: "Deadfall-1.0.0.pkg", sha256: digest) {
        precondition(text.contains(digest), "an update matched a digest it doesn't contain")
    }
    let integrity = "sha512-" + Data(count: 64).base64EncodedString()
    for name in ChangeReview.packageMatches(lock: data, integrity: integrity) {
        precondition(!name.isEmpty)
    }
    _ = ChangeReview.credentialWarning(text)
    _ = ChangeReview.scam(text)
    for name in ["requirements.txt", "pyproject.toml", ".codex/config.toml", "package.json",
                 "package-lock.json", ".vscode/tasks.json", ".mcp.json"] {
        for line in ProjectReview.inspect(name, text) { precondition(line.hasPrefix(name)) }
    }
    return 0
}
