import Foundation
import Network

/// A pretend internet for caged apps, after INetSim: every web request gets a believable, harmless answer,
/// and Deadfall writes down what was asked and what was sent. Plain HTTP is seen in full, HTTPS only by the
/// site's name. When INetSim runs (in a container, say), plain HTTP is handed to it and INetSim answers instead.
///
/// Caged programs reach it as their web proxy; the cage's sandbox lets them connect to nothing else.
final class FakeInternet: @unchecked Sendable {
    struct Request: Identifiable, Sendable {
        let id = UUID()
        let date = Date()
        let method: String
        let url: String
        let host: String
        let sent: Data              // the request body: what the program tried to upload
        let answeredBy: String
    }

    static let maxRequest = 4_000_000
    private(set) var port: UInt16 = 0
    private let listener: NWListener
    private let queue = DispatchQueue(label: "deadfall.fake-internet")
    private let inetsim: NWEndpoint?
    private let onRequest: @Sendable (Request) -> Void

    private init(listener: NWListener, inetsim: NWEndpoint?, onRequest: @escaping @Sendable (Request) -> Void) {
        self.listener = listener
        self.inetsim = inetsim
        self.onRequest = onRequest
    }

    /// Listens on a free port that only this Mac can reach. `inetsim` is INetSim's HTTP service as host:port.
    static func start(inetsim: String? = nil, onRequest: @escaping @Sendable (Request) -> Void) -> FakeInternet? {
        let params = NWParameters.tcp
        params.acceptLocalOnly = true
        params.requiredInterfaceType = .loopback
        guard let listener = try? NWListener(using: params, on: .any) else { return nil }
        let f = FakeInternet(listener: listener, inetsim: inetsim.flatMap(endpoint), onRequest: onRequest)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            switch state { case .ready, .failed, .cancelled: ready.signal(); default: break }
        }
        listener.newConnectionHandler = { [weak f] c in f?.serve(c) }
        listener.start(queue: f.queue)
        guard ready.wait(timeout: .now() + 3) == .success, let p = listener.port?.rawValue, p != 0 else { listener.cancel(); return nil }
        f.port = p
        return f
    }

    func stop() { listener.cancel() }
    deinit { listener.cancel() }

    static func endpoint(_ address: String) -> NWEndpoint? {
        let parts = address.trimmingCharacters(in: .whitespaces).split(separator: ":")
        guard parts.count == 2, let p = UInt16(parts[1]), let port = NWEndpoint.Port(rawValue: p) else { return nil }
        return .hostPort(host: NWEndpoint.Host(String(parts[0])), port: port)
    }

    // MARK: Serving

    private func serve(_ c: NWConnection) {
        c.start(queue: queue)
        read(c, Data())
    }

    private func read(_ c: NWConnection, _ soFar: Data) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { [self] data, _, done, error in
            var buf = soFar
            if let data { buf.append(data) }
            if let r = Self.parse(buf) { answer(c, r) }
            else if done || error != nil || buf.count > Self.maxRequest { c.cancel() }
            else { read(c, buf) }
        }
    }

    struct Parsed { let method: String, target: String, headers: [String: String], body: Data }

    /// One HTTP request, once its headers and Content-Length body have arrived.
    // ponytail: chunked uploads are logged without their body; add a chunked decoder if samples use it.
    static func parse(_ buf: Data) -> Parsed? {
        guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let lines = String(decoding: buf[..<end.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
        let first = lines[0].split(separator: " ", maxSplits: 2).map(String.init)
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            if let i = line.firstIndex(of: ":") {
                headers[line[..<i].lowercased()] = line[line.index(after: i)...].trimmingCharacters(in: .whitespaces)
            }
        }
        let length = min(Int(headers["content-length"] ?? "") ?? 0, maxRequest)
        let body = buf[end.upperBound...]
        guard body.count >= length else { return nil }
        return Parsed(method: first.first?.uppercased() ?? "?", target: first.count > 1 ? first[1] : "/", headers: headers, body: Data(body.prefix(length)))
    }

    private func answer(_ c: NWConnection, _ r: Parsed) {
        if r.method == "CONNECT" {
            let host = String(r.target.split(separator: ":").first ?? Substring(r.target))
            onRequest(Request(method: "CONNECT", url: "https://" + r.target, host: host, sent: Data(), answeredBy: "Deadfall"))
            // Without a certificate the program trusts, there's nothing to say over TLS: agree, then hang up.
            c.send(content: Data("HTTP/1.1 200 Connection established\r\n\r\n".utf8), completion: .contentProcessed { _ in c.cancel() })
            return
        }
        // A proxy client sends the whole URL; anything else sends a path and a Host header.
        let url = r.target.lowercased().hasPrefix("http") ? r.target : "http://\(r.headers["host"] ?? "unknown")\(r.target)"
        let parts = URLComponents(string: url)
        let host = parts?.host ?? r.headers["host"] ?? "unknown"
        let path = (parts?.percentEncodedPath).flatMap { $0.isEmpty ? nil : $0 } ?? "/"
        let query = parts?.percentEncodedQuery.map { "?" + $0 } ?? ""
        let reply: (Data, String) -> Void = { [self] response, by in
            onRequest(Request(method: r.method, url: url, host: host, sent: r.body, answeredBy: by))
            c.send(content: response, completion: .contentProcessed { _ in c.cancel() })
        }
        guard let inetsim else { return reply(Self.fake(path: path), "Deadfall") }
        forward(r, path: path + query, host: host, to: inetsim) { response in
            if let response { reply(response, "INetSim") } else { reply(Self.fake(path: path), "Deadfall") }
        }
    }

    /// Hands the request to INetSim as an ordinary (non-proxy) request and returns its whole response.
    private func forward(_ r: Parsed, path: String, host: String, to upstream: NWEndpoint, done: @escaping (Data?) -> Void) {
        let up = NWConnection(to: upstream, using: .tcp)
        var finished = false
        let finish: (Data?) -> Void = { [queue] d in
            queue.async { guard !finished else { return }; finished = true; up.cancel(); done(d) }
        }
        var head = "\(r.method) \(path) HTTP/1.0\r\nHost: \(host)\r\n"
        for (k, v) in r.headers where !["host", "connection", "proxy-connection", "content-length"].contains(k) { head += "\(k): \(v)\r\n" }
        head += "Content-Length: \(r.body.count)\r\nConnection: close\r\n\r\n"
        var response = Data()
        func pull() {
            up.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { data, _, isDone, error in
                if let data { response.append(data) }
                if isDone || error != nil || response.count > Self.maxRequest { finish(response.isEmpty ? nil : response) } else { pull() }
            }
        }
        up.stateUpdateHandler = { state in
            switch state {
            case .ready: up.send(content: Data(head.utf8) + r.body, completion: .contentProcessed { _ in pull() })
            case .failed, .waiting: finish(nil)
            default: break
            }
        }
        up.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 5) { finish(response.isEmpty ? nil : response) }
    }

    /// INetSim-style answers chosen by what the program asked for: a page, a picture, an empty script, a dummy file.
    static func fake(path: String) -> Data {
        let (type, body): (String, Data)
        switch (path as NSString).pathExtension.lowercased() {
        case "sh", "command", "bash", "zsh", "py", "pl", "rb", "js":
            (type, body) = ("text/plain", Data("#!/bin/sh\n# Deadfall's fake internet answered this download. Nothing real was fetched.\nexit 0\n".utf8))
        case "png", "jpg", "jpeg", "gif", "ico", "webp":
            (type, body) = ("image/png", Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")!)
        case "json": (type, body) = ("application/json", Data("{}".utf8))
        case "zip", "dmg", "pkg", "exe", "bin", "dylib", "so", "gz", "tar", "app", "jar":
            (type, body) = ("application/octet-stream", Data("This file came from Deadfall's fake internet. It is not a program.\n".utf8))
        default:
            (type, body) = ("text/html", Data("<html><head><title>OK</title></head><body><p>This page came from Deadfall's fake internet.</p></body></html>\n".utf8))
        }
        return Data("HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8) + body
    }
}
