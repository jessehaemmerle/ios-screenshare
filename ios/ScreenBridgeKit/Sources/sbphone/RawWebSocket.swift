#if os(Linux)
// Minimal RFC 6455 client for the Linux interop test only: Ubuntu's libcurl
// ships without WebSocket support, so URLSessionWebSocketTask cannot connect
// there. Plain ws:// to loopback; never used by the iOS app.
import Foundation
import Glibc
import ScreenBridgeKit

final class RawWebSocketConnection: RelayConnection {
    var onMessage: ((RelayMessage) -> Void)?
    var onClose: ((Error?) -> Void)?
    var bufferedBytes = 0

    private let url: URL
    private let token: String
    private let queue: DispatchQueue
    private var fd: Int32 = -1
    private let writeLock = NSLock()
    private var closed = false

    init(url: URL, token: String, queue: DispatchQueue) {
        self.url = url
        self.token = token
        self.queue = queue
    }

    func connect() {
        Thread.detachNewThread { [self] in
            do {
                try self.open()
                try self.readLoop()
            } catch {
                self.queue.async { self.fail(error) }
            }
        }
    }

    struct WSError: Error { let msg: String }

    private func open() throws {
        guard let host = url.host, let port = url.port else { throw WSError(msg: "need host:port") }
        fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        inet_pton(AF_INET, host == "localhost" ? "127.0.0.1" : host, &addr.sin_addr)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Glibc.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard rc == 0 else { throw WSError(msg: "connect failed") }
        let key = Data((0..<16).map { _ in UInt8.random(in: 0...255) }).base64EncodedString()
        var path = url.path.isEmpty ? "/" : url.path
        if let q = url.query { path += "?" + q }
        var req = "GET \(path) HTTP/1.1\r\nHost: \(host):\(port)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        req += "Sec-WebSocket-Key: \(key)\r\nSec-WebSocket-Version: 13\r\n"
        if !token.isEmpty { req += "Authorization: Bearer \(token)\r\n" }
        req += "\r\n"
        try writeAll(Array(req.utf8))
        var head: [UInt8] = []
        while !head.suffix(4).elementsEqual([13, 10, 13, 10]) {
            head.append(try readExactly(1)[0])
            guard head.count < 8192 else { throw WSError(msg: "header too long") }
        }
        guard String(decoding: head, as: UTF8.self).hasPrefix("HTTP/1.1 101") else {
            throw WSError(msg: "upgrade refused: \(String(decoding: head.prefix(40), as: UTF8.self))")
        }
    }

    private func readExactly(_ n: Int) throws -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress! + got, n - got, 0) }
            guard r > 0 else { throw WSError(msg: "connection closed") }
            got += r
        }
        return buf
    }

    private func writeAll(_ bytes: [UInt8]) throws {
        var sent = 0
        while sent < bytes.count {
            let r = bytes.withUnsafeBytes { Glibc.send(fd, $0.baseAddress! + sent, bytes.count - sent, Int32(MSG_NOSIGNAL)) }
            guard r > 0 else { throw WSError(msg: "send failed") }
            sent += r
        }
    }

    private func readLoop() throws {
        var message: [UInt8] = []
        var messageOpcode: UInt8 = 0
        while true {
            let h = try readExactly(2)
            let fin = h[0] & 0x80 != 0
            let opcode = h[0] & 0x0f
            var len = Int(h[1] & 0x7f)
            if len == 126 {
                let b = try readExactly(2)
                len = Int(b[0]) << 8 | Int(b[1])
            } else if len == 127 {
                len = try readExactly(8).reduce(0) { $0 << 8 | Int($1) }
            }
            guard len <= Limits.maxNoiseMessage + 64 else { throw WSError(msg: "frame too large") }
            let payload = len > 0 ? try readExactly(len) : []
            switch opcode {
            case 0x8:
                throw WSError(msg: "closed by server")
            case 0x9:
                try frame(opcode: 0xA, payload)
                continue
            case 0xA:
                continue
            case 0x0:
                message += payload
            default:
                messageOpcode = opcode
                message = payload
            }
            guard fin else { continue }
            let m = message, op = messageOpcode
            queue.async { [self] in
                guard !closed else { return }
                if op == 0x2 {
                    onMessage?(.binary(m))
                } else if op == 0x1, let s = String(bytes: m, encoding: .utf8),
                          let data = s.data(using: .utf8),
                          let hint = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                          hint["t"] as? String == "peer" {
                    onMessage?(.presence(hint["present"] as? Bool ?? false))
                }
            }
        }
    }

    private func frame(opcode: UInt8, _ payload: [UInt8]) throws {
        var out: [UInt8] = [0x80 | opcode]
        if payload.count < 126 {
            out.append(0x80 | UInt8(payload.count))
        } else if payload.count <= 0xffff {
            out += [UInt8(0x80 | 126), UInt8(payload.count >> 8), UInt8(payload.count & 0xff)]
        } else {
            out.append(0x80 | 127)
            out += (0..<8).reversed().map { UInt8(truncatingIfNeeded: payload.count >> ($0 * 8)) }
        }
        let mask = (0..<4).map { _ in UInt8.random(in: 0...255) }
        out += mask
        out += payload.enumerated().map { $0.element ^ mask[$0.offset % 4] }
        writeLock.lock()
        defer { writeLock.unlock() }
        try writeAll(out)
    }

    func send(_ bytes: [UInt8]) {
        do { try frame(opcode: 0x2, bytes) } catch { queue.async { self.fail(error) } }
    }

    private func fail(_ error: Error?) {
        guard !closed else { return }
        close()
        onClose?(error)
    }

    func close() {
        guard !closed else { return }
        closed = true
        shutdown(fd, Int32(SHUT_RDWR))
        Glibc.close(fd)
    }
}
#endif
