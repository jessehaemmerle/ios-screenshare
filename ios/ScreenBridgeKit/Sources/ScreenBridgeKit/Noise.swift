#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// Errors raised by the Noise implementation.
public enum NoiseError: Error, Equatable {
    case badKey
    case outOfOrder
    case messageTooShort
    case messageTooLarge
    case decryptFailed
    case nonceExhausted
}

/// An X25519 key pair.
public struct X25519Key {
    let key: Curve25519.KeyAgreement.PrivateKey

    /// Generates a fresh key from the system CSPRNG.
    public init() { key = Curve25519.KeyAgreement.PrivateKey() }

    /// Restores a key from its 32-byte private representation.
    public init(privateKey: [UInt8]) throws {
        guard privateKey.count == 32 else { throw NoiseError.badKey }
        key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
    }

    public var privateKey: [UInt8] { [UInt8](key.rawRepresentation) }
    public var publicKey: [UInt8] { [UInt8](key.publicKey.rawRepresentation) }

    func dh(_ remote: [UInt8]) throws -> [UInt8] {
        let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: remote)
        let shared = try key.sharedSecretFromKeyAgreement(with: pub)
        return shared.withUnsafeBytes { [UInt8]($0) }
    }
}

private func sha256(_ data: [UInt8]) -> [UInt8] { [UInt8](SHA256.hash(data: data)) }

private func hmac(_ key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    [UInt8](HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
}

/// Noise HKDF (section 4.3) with HMAC-SHA256.
private func hkdf(_ ck: [UInt8], _ ikm: [UInt8], outputs: Int) -> [[UInt8]] {
    let temp = hmac(ck, ikm)
    let o1 = hmac(temp, [1])
    let o2 = hmac(temp, o1 + [2])
    if outputs == 2 { return [o1, o2] }
    return [o1, o2, hmac(temp, o2 + [3])]
}

/// Noise CipherState with AESGCM: nonce = 4 zero bytes ‖ 64-bit big-endian counter.
final class CipherState {
    private let key: SymmetricKey
    private var n: UInt64 = 0

    init(key: [UInt8]) { self.key = SymmetricKey(data: key) }

    private func nonce() throws -> AES.GCM.Nonce {
        guard n < UInt64.max else { throw NoiseError.nonceExhausted }
        var bytes = [UInt8](repeating: 0, count: 12)
        for i in 0..<8 { bytes[4 + i] = UInt8(truncatingIfNeeded: n >> (56 - 8 * UInt64(i))) }
        return try AES.GCM.Nonce(data: bytes)
    }

    func encrypt(ad: [UInt8], _ plaintext: [UInt8]) throws -> [UInt8] {
        let box = try AES.GCM.seal(plaintext, using: key, nonce: nonce(), authenticating: ad)
        n += 1
        return [UInt8](box.ciphertext) + [UInt8](box.tag)
    }

    func decrypt(ad: [UInt8], _ ciphertext: [UInt8]) throws -> [UInt8] {
        guard ciphertext.count >= 16 else { throw NoiseError.messageTooShort }
        let box = try AES.GCM.SealedBox(nonce: nonce(), ciphertext: ciphertext.dropLast(16), tag: ciphertext.suffix(16))
        guard let pt = try? AES.GCM.open(box, using: key, authenticating: ad) else { throw NoiseError.decryptFailed }
        n += 1
        return [UInt8](pt)
    }
}

/// Noise SymmetricState for SHA-256 / AESGCM.
struct SymmetricState {
    private(set) var ck: [UInt8]
    private(set) var h: [UInt8]
    private var cipher: CipherState?

    init(protocolName: String) {
        let name = Array(protocolName.utf8)
        h = name.count <= 32 ? name + [UInt8](repeating: 0, count: 32 - name.count) : sha256(name)
        ck = h
    }

    mutating func mixHash(_ data: [UInt8]) { h = sha256(h + data) }

    mutating func mixKey(_ ikm: [UInt8]) {
        let out = hkdf(ck, ikm, outputs: 2)
        ck = out[0]
        cipher = CipherState(key: out[1])
    }

    mutating func mixKeyAndHash(_ ikm: [UInt8]) {
        let out = hkdf(ck, ikm, outputs: 3)
        ck = out[0]
        mixHash(out[1])
        cipher = CipherState(key: out[2])
    }

    mutating func encryptAndHash(_ pt: [UInt8]) throws -> [UInt8] {
        let ct = try cipher.map { try $0.encrypt(ad: h, pt) } ?? pt
        mixHash(ct)
        return ct
    }

    mutating func decryptAndHash(_ ct: [UInt8]) throws -> [UInt8] {
        let pt = try cipher.map { try $0.decrypt(ad: h, ct) } ?? ct
        mixHash(ct)
        return pt
    }

    func split() -> (CipherState, CipherState) {
        let out = hkdf(ck, [], outputs: 2)
        return (CipherState(key: out[0]), CipherState(key: out[1]))
    }
}

/// Encrypts and decrypts transport messages after the handshake. Messages
/// must be opened in the order they were sealed (the relay preserves order).
public final class Transport {
    private let sendState: CipherState
    private let recvState: CipherState
    private let lock = NSLock()

    init(send: CipherState, recv: CipherState) {
        sendState = send
        recvState = recv
    }

    /// Encrypts one chunk plaintext (at most `Limits.maxChunkPlaintext` bytes).
    public func seal(_ plaintext: [UInt8]) throws -> [UInt8] {
        guard plaintext.count <= Limits.maxChunkPlaintext else { throw NoiseError.messageTooLarge }
        lock.lock()
        defer { lock.unlock() }
        return try sendState.encrypt(ad: [], plaintext)
    }

    /// Authenticates and decrypts the next message. A failure means the
    /// session is broken and must be torn down.
    public func open(_ ciphertext: [UInt8]) throws -> [UInt8] {
        guard ciphertext.count <= Limits.maxNoiseMessage else { throw NoiseError.messageTooLarge }
        lock.lock()
        defer { lock.unlock() }
        return try recvState.decrypt(ad: [], ciphertext)
    }
}

/// The iPhone side of Noise_IK (session) and Noise_IKpsk1 (pairing):
///
///     <- s
///     ...
///     -> e, es, s, ss [, psk]
///     <- e, ee, se
public struct NoiseInitiator {
    private var ss: SymmetricState
    private let s: X25519Key
    private let rs: [UInt8]
    private let psk: [UInt8]?
    private var e: X25519Key
    private var step = 0

    /// - Parameter fixedEphemeral: only for test vectors.
    init(prologue: [UInt8], localStatic: X25519Key, remoteStatic: [UInt8], psk: [UInt8]?,
         fixedEphemeral: X25519Key? = nil) throws {
        guard remoteStatic.count == 32, psk == nil || psk!.count == 32 else { throw NoiseError.badKey }
        let name = psk == nil ? "Noise_IK_25519_AESGCM_SHA256" : "Noise_IKpsk1_25519_AESGCM_SHA256"
        ss = SymmetricState(protocolName: name)
        ss.mixHash(prologue)
        ss.mixHash(remoteStatic) // pre-message: <- s
        s = localStatic
        rs = remoteStatic
        self.psk = psk
        e = fixedEphemeral ?? X25519Key()
    }

    /// Starts a handshake bound to `mode` and `room` via the prologue.
    public init(mode: NoiseMode, room: [UInt8], localStatic: X25519Key, remoteStatic: [UInt8], psk: [UInt8]?) throws {
        guard (mode == .pairing) == (psk != nil), room.count == 32 else { throw NoiseError.badKey }
        try self.init(prologue: prologue(mode: mode, room: room), localStatic: localStatic,
                      remoteStatic: remoteStatic, psk: psk)
    }

    /// The handshake hash (channel binding), valid after message 2.
    public var handshakeHash: [UInt8] { ss.h }

    public mutating func writeMessage1(payload: [UInt8]) throws -> [UInt8] {
        guard step == 0 else { throw NoiseError.outOfOrder }
        step = 1
        var out = e.publicKey
        ss.mixHash(e.publicKey)
        if psk != nil { ss.mixKey(e.publicKey) }
        ss.mixKey(try e.dh(rs))                       // es
        out += try ss.encryptAndHash(s.publicKey)      // s
        ss.mixKey(try s.dh(rs))                       // ss
        if let psk { ss.mixKeyAndHash(psk) }          // psk1
        out += try ss.encryptAndHash(payload)
        return out
    }

    public mutating func readMessage2(_ msg: [UInt8]) throws -> (payload: [UInt8], transport: Transport) {
        guard step == 1 else { throw NoiseError.outOfOrder }
        step = 2
        guard msg.count >= 32 + 16 else { throw NoiseError.messageTooShort }
        guard msg.count <= Limits.maxNoiseMessage else { throw NoiseError.messageTooLarge }
        let re = Array(msg[0..<32])
        ss.mixHash(re)
        if psk != nil { ss.mixKey(re) }
        ss.mixKey(try e.dh(re))                       // ee
        ss.mixKey(try s.dh(re))                       // se
        let payload = try ss.decryptAndHash(Array(msg[32...]))
        let (c1, c2) = ss.split()
        return (payload, Transport(send: c1, recv: c2))
    }
}
