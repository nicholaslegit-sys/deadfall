import Foundation

enum ReleasePolicy {
    /// Only inspect output from a successful gh verification under the pinned workflow and ref.
    /// Bind the verified statement to both the requested package and the root installer digest.
    static func matches(_ json: String, name: String, sha256: String) -> Bool {
        guard sha256.utf8.count == 64, sha256.allSatisfy(\.isHexDigit),
              let entries = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: Any]] else { return false }
        for entry in entries {
            guard let verification = entry["verificationResult"] as? [String: Any],
                  let statement = verification["statement"] as? [String: Any],
                  let subjects = statement["subject"] as? [[String: Any]] else { continue }
            for subject in subjects {
                guard let path = subject["name"] as? String,
                      (path as NSString).lastPathComponent == name,
                      let digest = subject["digest"] as? [String: String] else { continue }
                if digest["sha256"] == sha256 { return true }
            }
        }
        return false
    }
}
