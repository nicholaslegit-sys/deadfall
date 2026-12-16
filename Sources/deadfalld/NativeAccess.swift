#if DEADFALL_ES
import EndpointSecurity
import Foundation
import Darwin

/// Only the opt-in, explicitly guarded regular files go to AUTH_OPEN. Broad directory
/// policies and decoys continue through the existing notification engine.
enum NativeAccess {
    private static var client: OpaquePointer?

    private static func string(_ token: es_string_token_t) -> String {
        guard token.length > 0 else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: token.data, count: Int(token.length)), as: UTF8.self)
    }

    static func start(_ config: Config) -> String {
        guard !config.prevent.isEmpty && config.response != "alert" else { return "" }
        let rules = config.guards.filter { config.prevent.contains($0.root) && !$0.root.hasSuffix("/") && !$0.anySigned }
        guard !rules.isEmpty else { return "No eligible custom files for preventive access checks." }
        var candidate: OpaquePointer?
        let result = es_new_client(&candidate) { es, pointer in
            let message = pointer.pointee
            guard message.event_type == ES_EVENT_TYPE_AUTH_OPEN else { return }
            let file = message.event.open.file.pointee
            let process = message.process.pointee
            let path = string(file.path)
            var denied = false
            var exe = ""
            // No file I/O, signatures, UI or synchronous logging on the authorization queue.
            if !file.path_truncated && !process.is_platform_binary && !process.executable.pointee.path_truncated,
               file.stat.st_uid == config.uid, (file.stat.st_mode & S_IFMT) == S_IFREG,
               config.uid != 0, process.audit_token.val.1 == config.uid,
               Date().timeIntervalSince1970 >= config.alertUntil,
               let rule = rules.first(where: { $0.root == path }) {
                exe = string(process.executable.pointee.path)
                var hash = process.cdhash
                let cdhash = withUnsafeBytes(of: &hash) { $0.map { String(format: "%02x", $0) }.joined() }
                let actor = Proc(pid: 0, exe: exe, teamID: string(process.team_id), cdhash: cdhash)
                denied = !exe.isEmpty && exe != config.app + "/Contents/MacOS/Deadfall"
                    && !rule.apps.contains { $0.matches(actor) } && !config.trusted.contains { $0.matches(actor) }
            }
            let response = es_respond_flags_result(es, pointer, denied ? 0 : UInt32.max, false)
            guard denied && response == ES_RESPOND_RESULT_SUCCESS else { return }
            let program = exe
            DispatchQueue.global(qos: .utility).async {
                record(["id": UUID().uuidString, "time": iso.string(from: Date()), "severity": Severity.critical.rawValue,
                        "rule": "guarded-file", "title": "Deadfall denied a file open", "detail": "\(program) tried to open \(path).",
                        "pid": 0, "pgid": 0, "scope": "process", "exe": program, "team": "", "platform": false,
                        "target": path, "action": "alert"])
            }
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let es = candidate else {
            return "Preventive access unavailable. Check Endpoint Security approval and Full Disk Access. Monitoring continues."
        }
        let failure = "Preventive access could not subscribe. Monitoring continues."
        guard es_unmute_all_target_paths(es) == ES_RETURN_SUCCESS,
              es_invert_muting(es, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else {
            es_delete_client(es)
            return failure
        }
        for rule in rules {
            guard rule.root.withCString({ es_mute_path(es, $0, ES_MUTE_PATH_TYPE_TARGET_LITERAL) }) == ES_RETURN_SUCCESS else {
                es_delete_client(es)
                return failure
            }
        }
        var event = ES_EVENT_TYPE_AUTH_OPEN
        guard es_subscribe(es, &event, 1) == ES_RETURN_SUCCESS else {
            es_delete_client(es)
            return failure
        }
        client = es
        return ""
    }
}
#endif
