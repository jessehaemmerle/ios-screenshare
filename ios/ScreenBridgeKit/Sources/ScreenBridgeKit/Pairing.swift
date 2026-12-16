#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

let protocolTag = "ScreenBridge/1"

/// Base64url without padding (RFC 4648 §5), as used by the Go side.
public enum Base64URL {
    public static func encode(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ s: String) -> [UInt8]? {
        guard s.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else { return nil }
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        b += String(repeating: "=", count: (4 - b.count % 4) % 4)
        return Data(base64Encoded: b).map { [UInt8]($0) }
    }
}

/// Binds protocol version, mode and room into the handshake.
public func prologue(mode: NoiseMode, room: [UInt8]) -> [UInt8] {
    Array(protocolTag.utf8) + [mode.rawValue] + room
}

/// Rendezvous room for a pairing secret: HKDF-SHA256(psk, info).
public func pairingRoom(psk: [UInt8]) -> [UInt8] {
    let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: psk), salt: [UInt8](),
                                     info: Array("\(protocolTag) pairing room".utf8), outputByteCount: 32)
    return key.withUnsafeBytes { [UInt8]($0) }
}

public func encodeRoom(_ room: [UInt8]) -> String { Base64URL.encode(room) }

public func decodeRoom(_ s: String) throws -> [UInt8] {
    guard let r = Base64URL.decode(s), r.count == 32 else { throw WireError.malformed("bad room") }
    return r
}

/// Short human-comparable fingerprint "XXXX-XXXX-XXXX" (first 60 bits of SHA-256).
public func fingerprint(publicKey: [UInt8]) -> String {
    let h = [UInt8](SHA256.hash(data: publicKey))
    var v: UInt64 = 0
    for i in 0..<8 { v = v << 8 | UInt64(h[i]) }
    let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    var out = ""
    for i in 0..<12 {
        if i > 0 && i % 4 == 0 { out.append("-") }
        out.append(alphabet[Int((v >> (59 - 5 * UInt64(i))) & 31)])
    }
    return out
}

/// Validates a device or PC name (1–64 bytes, no control characters).
public func validateName(_ n: String) throws {
    guard !n.isEmpty, n.utf8.count <= 64,
          !n.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || $0 == "\u{FFFD}" }) else {
        throw WireError.malformed("bad name")
    }
}

/// Makes an untrusted display name valid: drops control/format characters,
/// trims whitespace, truncates to 64 UTF-8 bytes on a character boundary.
public func sanitizeName(_ n: String, fallback: String) -> String {
    let cleaned = String(String.UnicodeScalarView(n.unicodeScalars.filter {
        !CharacterSet.controlCharacters.contains($0) && $0 != "\u{FFFD}"
    })).trimmingCharacters(in: .whitespaces)
    var out = ""
    for ch in cleaned {
        if out.utf8.count + String(ch).utf8.count > 64 { break }
        out.append(ch)
    }
    out = out.trimmingCharacters(in: .whitespaces)
    return out.isEmpty ? fallback : out
}

/// Accepts wss:// URLs, and ws:// only to loopback (development).
public func validateRelayURL(_ s: String) throws -> URL {
    guard let c = URLComponents(string: s), let host = c.host, !host.isEmpty,
          c.user == nil, c.password == nil, c.query == nil, c.fragment == nil, let url = c.url else {
        throw WireError.malformed("bad relay URL")
    }
    switch c.scheme {
    case "wss":
        return url
    case "ws" where host == "localhost" || host == "127.0.0.1" || host == "::1":
        return url
    default:
        throw WireError.malformed("relay URL must use wss://")
    }
}

/// Builds the relay endpoint. The access token goes in a header, never here.
public func connectURL(relay: String, room: [UInt8], role: String) throws -> URL {
    let base = try validateRelayURL(relay)
    var c = URLComponents(url: base.appendingPathComponent("v1").appendingPathComponent("connect"),
                          resolvingAgainstBaseURL: false)!
    c.queryItems = [URLQueryItem(name: "room", value: encodeRoom(room)), URLQueryItem(name: "role", value: role)]
    return c.url!
}

/// The content of a pairing QR code shown by the PC.
public struct PairingPayload: Equatable {
    public let relay: String
    public let token: String
    public let pcName: String
    public let pcKey: [UInt8]
    public let psk: [UInt8]

    private struct JSON: Decodable {
        let v: Int
        let r: String
        let t: String?
        let n: String
        let k: String
        let p: String
    }

    /// Strictly parses "SB1:" + base64url(JSON).
    public static func parse(_ text: String) throws -> PairingPayload {
        guard text.utf8.count <= 1024, text.hasPrefix("SB1:") else { throw WireError.malformed("not a ScreenBridge code") }
        guard let raw = Base64URL.decode(String(text.dropFirst(4))),
              let j = try? JSONDecoder().decode(JSON.self, from: Data(raw)) else {
            throw WireError.malformed("bad pairing code")
        }
        guard j.v == 1 else { throw WireError.malformed("unsupported version") }
        guard let key = Base64URL.decode(j.k), key.count == 32, key != [UInt8](repeating: 0, count: 32),
              let psk = Base64URL.decode(j.p), psk.count == 32, psk != [UInt8](repeating: 0, count: 32) else {
            throw WireError.malformed("bad key")
        }
        let token = j.t ?? ""
        guard token.utf8.count <= 256, token.utf8.allSatisfy({ $0 >= 0x21 && $0 <= 0x7e }) else {
            throw WireError.malformed("bad token")
        }
        _ = try validateRelayURL(j.r)
        try validateName(j.n)
        return PairingPayload(relay: j.r, token: token, pcName: j.n, pcKey: key, psk: psk)
    }
}

/// Phone → PC payload in pairing message 1.
public struct PairingRequest: Codable {
    public let name: String
    public init(name: String) { self.name = name }
}

/// PC → phone payload in pairing message 2.
public struct PairingAccept: Codable {
    public let room: String
    public let name: String
}
