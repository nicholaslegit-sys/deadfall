import Foundation
import Network

/// A pretend internet for caged apps, after INetSim: every web request gets a believable, harmless answer,
/// and Deadfall writes down what was asked and what was sent. Plain HTTP is seen in full, HTTPS only by the
/// site's name. When INetSim runs (in a container, say), plain HTTP is handed to it and INetSim answers instead.
/// In Tor mode nothing is made up: every request is written down, then really sent out through Tor's SOCKS port.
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

    /// Tor's SOCKS port on this Mac, and this cage's own password there: Tor gives each password its own circuits.
    struct Socks: Sendable { let port: UInt16; let password: String }

    static let maxRequest = 4_000_000
    private(set) var port: UInt16 = 0
    private let listener: NWListener
    private let queue = DispatchQueue(label: "deadfall.fake-internet")
    private let inetsim: NWEndpoint?
    private let tor: Socks?
    private let onRequest: @Sendable (Request) -> Void
    private var live: [ObjectIdentifier: NWConnection] = [:]      // every open connection; touched only on `queue`
    private var stopped = false

    private init(listener: NWListener, inetsim: NWEndpoint?, tor: Socks?, onRequest: @escaping @Sendable (Request) -> Void) {
        self.listener = listener
        self.inetsim = inetsim
        self.tor = tor
        self.onRequest = onRequest
    }

    /// Listens on a free port that only this Mac can reach. `inetsim` is INetSim's HTTP service as host:port;
    /// with `tor`, requests go out through Tor instead of being answered here.
    static func start(inetsim: String? = nil, tor: Socks? = nil, onRequest: @escaping @Sendable (Request) -> Void) -> FakeInternet? {
        let params = NWParameters.tcp
        params.acceptLocalOnly = true
        params.requiredInterfaceType = .loopback
        guard let listener = try? NWListener(using: params, on: .any) else { return nil }
        let f = FakeInternet(listener: listener, inetsim: inetsim.flatMap(endpoint), tor: tor, onRequest: onRequest)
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

    /// Ends the proxy and every connection through it, so nothing the app left running can keep using it.
    func stop() {
        queue.async { [self] in
            stopped = true
            listener.cancel()
            live.values.forEach { $0.cancel() }
            live = [:]
        }
    }
    deinit { listener.cancel() }

    static func endpoint(_ address: String) -> NWEndpoint? {
        let parts = address.trimmingCharacters(in: .whitespaces).split(separator: ":")
        guard parts.count == 2, let p = UInt16(parts[1]), let port = NWEndpoint.Port(rawValue: p) else { return nil }
        return .hostPort(host: NWEndpoint.Host(String(parts[0])), port: port)
    }

    // MARK: Serving

    /// Connections at once, each holding up to maxRequest: a caged app opening thousands can't fill Deadfall's memory.
    static let maxConnections = 64

    private func serve(_ c: NWConnection) {
        guard live.count < Self.maxConnections else { return c.cancel() }
        track(c)
        read(c, Data())
    }

    /// Starts a connection on `queue` and keeps it in `live` until it's cancelled.
    private func track(_ c: NWConnection, _ onState: @escaping (NWConnection.State) -> Void = { _ in }) {
        let id = ObjectIdentifier(c)
        c.stateUpdateHandler = { [weak self] state in
            if case .cancelled = state { self?.live[id] = nil }
            onState(state)
        }
        live[id] = c
        c.start(queue: queue)
        if stopped { c.cancel() }
    }

    private func read(_ c: NWConnection, _ soFar: Data) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { [self] data, _, done, error in
            var buf = soFar
            if let data { buf.append(data) }
            if let r = Self.parse(buf) { answer(c, r) }
            // Headers that never end are no request: 64 KB is far more than any real one.
            else if done || error != nil || buf.count > Self.maxRequest || (buf.count > 65_536 && buf.range(of: Data("\r\n\r\n".utf8)) == nil) { c.cancel() }
            else { read(c, buf) }
        }
    }

    /// `rest` is whatever came after the request, such as a TLS hello sent before the tunnel was agreed.
    struct Parsed { let method: String, target: String, headers: [String: String], body: Data, rest: Data }

    /// One HTTP request, once its headers and Content-Length body have arrived.
    // Limit: chunked uploads are logged without their body (and in Tor mode not sent); add a chunked decoder if samples use it.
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
        // The caged app writes this header: a negative length would cut the body at -1 and crash Deadfall.
        let length = min(max(Int(headers["content-length"] ?? "") ?? 0, 0), maxRequest)
        let body = buf[end.upperBound...]
        guard body.count >= length else { return nil }
        return Parsed(method: first.first?.uppercased() ?? "?", target: first.count > 1 ? first[1] : "/", headers: headers,
                      body: Data(body.prefix(length)), rest: Data(body.dropFirst(length)))
    }

    private func answer(_ c: NWConnection, _ r: Parsed) {
        if r.method == "CONNECT" {
            let u = URLComponents(string: "//" + r.target), host = u?.host ?? r.target
            onRequest(Request(method: "CONNECT", url: "https://" + r.target, host: host, sent: Data(), answeredBy: tor == nil ? "Deadfall" : "Tor"))
            let ok = Data("HTTP/1.1 200 Connection established\r\n\r\n".utf8)
            // Without a certificate the program trusts, there's nothing to say over TLS: agree, then hang up.
            guard tor != nil else { return c.send(content: ok, completion: .contentProcessed { _ in c.cancel() }) }
            return socks(host, u?.port.flatMap { UInt16(exactly: $0) } ?? 443) { [self] up, rep in
                guard let up else { return c.send(content: Self.failure(rep), completion: .contentProcessed { _ in c.cancel() }) }
                c.send(content: ok, completion: .idempotent)
                if !r.rest.isEmpty { up.send(content: r.rest, completion: .idempotent) }
                var open = 2                                 // both ways stay open until each side is done sending
                let ended = { open -= 1; if open == 0 { c.cancel(); up.cancel() } }
                pipe(c, up, ended)
                pipe(up, c, ended)
            }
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
        if tor != nil {
            // Written down before it goes, so a plain-HTTP upload is seen even though it really leaves.
            // One request per connection: the origin gets it with Connection: close, and the app's connection closes after.
            onRequest(Request(method: r.method, url: url, host: host, sent: r.body, answeredBy: "Tor"))
            return socks(host, parts?.port.flatMap { UInt16(exactly: $0) } ?? 80) { [self] up, rep in
                guard let up else { return c.send(content: Self.failure(rep), completion: .contentProcessed { _ in c.cancel() }) }
                var head = "\(r.method) \(path + query) HTTP/1.1\r\n"
                for (k, v) in r.headers where !k.hasPrefix("proxy-") && !["connection", "keep-alive"].contains(k) { head += "\(k): \(v)\r\n" }
                if r.headers["host"] == nil { head += "host: \(host)\r\n" }
                up.send(content: Data((head + "connection: close\r\n\r\n").utf8) + r.body, completion: .idempotent)
                pipe(up, c) { c.cancel(); up.cancel() }
            }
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
        track(up) { state in
            switch state {
            case .ready: up.send(content: Data(head.utf8) + r.body, completion: .contentProcessed { _ in pull() })
            case .failed, .waiting: finish(nil)
            default: break
            }
        }
        queue.asyncAfter(deadline: .now() + 5) { finish(response.isEmpty ? nil : response) }
    }

    // MARK: Tor

    /// Opens a tunnel to host:port through Tor's SOCKS port, offering only a username and password so this cage gets
    /// its own circuits. A name goes to Tor as a name and Tor's exit looks it up: Deadfall never resolves it here,
    /// which would leak the lookup outside Tor. Hands back the open tunnel, or nil and the SOCKS reply code (0xFF: Tor didn't answer).
    private func socks(_ host: String, _ port: UInt16, done: @escaping (NWConnection?, UInt8) -> Void) {
        guard let tor, let request = Self.socksRequest(host, port), let torPort = NWEndpoint.Port(rawValue: tor.port) else { return done(nil, 0x01) }
        let up = NWConnection(host: "127.0.0.1", port: torPort, using: .tcp)
        let user = Array("deadfall".utf8), pass = Array(tor.password.utf8)
        var settled = false
        func fail(_ rep: UInt8) { if !settled { settled = true; up.cancel(); done(nil, rep) } }
        func need(_ n: Int, _ then: @escaping ([UInt8]) -> Void) {
            up.receive(minimumIncompleteLength: n, maximumLength: n) { d, _, _, _ in
                if let d, d.count == n { then([UInt8](d)) } else { fail(0x01) }
            }
        }
        track(up) { state in
            switch state {
            case .ready:
                up.send(content: Data([5, 1, 2]), completion: .idempotent)                 // SOCKS5, username and password only
                need(2) { m in
                    guard m == [5, 2] else { return fail(0x01) }
                    up.send(content: Data([1, UInt8(user.count)] + user + [UInt8(pass.count)] + pass), completion: .idempotent)
                    need(2) { a in
                        guard a[1] == 0 else { return fail(0x01) }
                        up.send(content: request, completion: .idempotent)
                        need(4) { r in                                                     // 05 REP 00 ATYP, then the bound address
                            let finish: ([UInt8]) -> Void = { _ in
                                if r[1] == 0 { settled = true; done(up, 0) } else { fail(r[1]) }
                            }
                            guard r[0] == 5 else { return fail(0x01) }
                            switch r[3] {
                            case 1: need(6, finish)
                            case 4: need(18, finish)
                            case 3: need(1) { n in need(Int(n[0]) + 2, finish) }
                            default: fail(0x01)
                            }
                        }
                    }
                }
            case .failed, .waiting: fail(0xFF)
            default: break
            }
        }
    }

    /// SOCKS5 CONNECT to host:port. IP addresses are read as written, never looked up; anything else is sent as a name.
    static func socksRequest(_ host: String, _ port: UInt16) -> Data? {
        let h = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        var req: [UInt8] = [5, 1, 0]
        if let v4 = IPv4Address(h) { req += [1] + v4.rawValue }
        else if let v6 = IPv6Address(h) { req += [4] + v6.rawValue }
        else {
            let name = Array(h.utf8)
            guard (1...255).contains(name.count), !name.contains(0) else { return nil }
            req += [3, UInt8(name.count)] + name
        }
        return Data(req + [UInt8(port >> 8), UInt8(port & 0xFF)])
    }

    /// Copies `from` into `to` until `from` is done sending, then tells `to` so and calls `ended`. An error closes both.
    private func pipe(_ from: NWConnection, _ to: NWConnection, _ ended: @escaping () -> Void) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { [self] data, _, done, error in
            let next: (NWError?) -> Void = { [self] sendError in
                if sendError != nil || error != nil { from.cancel(); to.cancel() }
                else if done { to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in ended() }) }
                else { pipe(from, to, ended) }
            }
            if let data, !data.isEmpty { to.send(content: data, completion: .contentProcessed(next)) } else { next(nil) }
        }
    }

    /// What the app hears when Tor couldn't get through, by SOCKS reply code.
    static func failure(_ rep: UInt8) -> Data {
        let onion = ["The .onion site wasn't found. It may be offline.", "The .onion site's details didn't make sense to Tor.",
                     "Tor couldn't reach the .onion site.", "Tor couldn't meet the .onion site.", "The .onion site wants a key you haven't given.",
                     "The .onion site turned down the key.", "That isn't a real .onion address."]
        let (status, text): (String, String) = switch rep {
        case 0xFF: ("503 Service Unavailable", "Deadfall couldn't reach Tor.")
        case 0x06, 0xF7: ("504 Gateway Timeout", "Tor took too long to reach the site.")
        case 0xF0...0xF6: ("502 Bad Gateway", onion[Int(rep - 0xF0)])
        default: ("502 Bad Gateway", "Tor couldn't reach the site (SOCKS error \(rep)).")
        }
        return Data("HTTP/1.1 \(status)\r\nContent-Type: text/plain\r\nContent-Length: \(text.utf8.count + 1)\r\nConnection: close\r\n\r\n\(text)\n".utf8)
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
