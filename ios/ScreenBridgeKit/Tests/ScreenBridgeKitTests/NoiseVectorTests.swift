import XCTest
@testable import ScreenBridgeKit

/// Runs the official cacophony vectors for the two patterns ScreenBridge uses
/// through our initiator implementation.
final class NoiseVectorTests: XCTestCase {
    struct Vector: Decodable {
        let protocol_name: String
        let init_prologue: String
        let init_static: String
        let init_ephemeral: String
        let init_remote_static: String
        let init_psks: [String]?
        let handshake_hash: String
        let messages: [Message]
        struct Message: Decodable { let payload: String; let ciphertext: String }
    }

    func testVectors() throws {
        struct File: Decodable { let vectors: [Vector] }
        let file = try JSONDecoder().decode(File.self, from: Fixtures.data("noise/vectors.json"))
        XCTAssertEqual(file.vectors.count, 2)
        for v in file.vectors {
            try run(v)
        }
    }

    private func run(_ v: Vector) throws {
        let psk = v.init_psks?.first.map { [UInt8](hex: $0) }
        var hs = try NoiseInitiator(
            prologue: [UInt8](hex: v.init_prologue),
            localStatic: try X25519Key(privateKey: [UInt8](hex: v.init_static)),
            remoteStatic: [UInt8](hex: v.init_remote_static),
            psk: psk,
            fixedEphemeral: try X25519Key(privateKey: [UInt8](hex: v.init_ephemeral)))

        let m1 = try hs.writeMessage1(payload: [UInt8](hex: v.messages[0].payload))
        XCTAssertEqual(m1.hex, v.messages[0].ciphertext, "\(v.protocol_name) msg1")

        let (payload2, transport) = try hs.readMessage2([UInt8](hex: v.messages[1].ciphertext))
        XCTAssertEqual(payload2.hex, v.messages[1].payload, "\(v.protocol_name) msg2")
        XCTAssertEqual(hs.handshakeHash.hex, v.handshake_hash, "\(v.protocol_name) hash")

        // Transport messages alternate initiator → responder → initiator …
        for (i, m) in v.messages.dropFirst(2).enumerated() {
            if i % 2 == 0 {
                XCTAssertEqual(try transport.seal([UInt8](hex: m.payload)).hex, m.ciphertext, "\(v.protocol_name) t\(i)")
            } else {
                XCTAssertEqual(try transport.open([UInt8](hex: m.ciphertext)).hex, m.payload, "\(v.protocol_name) t\(i)")
            }
        }
    }

    func testTamperedMessage2IsRejected() throws {
        struct File: Decodable { let vectors: [Vector] }
        let v = try JSONDecoder().decode(File.self, from: Fixtures.data("noise/vectors.json")).vectors[0]
        var hs = try NoiseInitiator(
            prologue: [UInt8](hex: v.init_prologue),
            localStatic: try X25519Key(privateKey: [UInt8](hex: v.init_static)),
            remoteStatic: [UInt8](hex: v.init_remote_static), psk: nil,
            fixedEphemeral: try X25519Key(privateKey: [UInt8](hex: v.init_ephemeral)))
        _ = try hs.writeMessage1(payload: [UInt8](hex: v.messages[0].payload))
        var bad = [UInt8](hex: v.messages[1].ciphertext)
        bad[bad.count - 1] ^= 1
        XCTAssertThrowsError(try hs.readMessage2(bad))
    }

    func testStepsCannotBeReordered() throws {
        var hs = try NoiseInitiator(prologue: [], localStatic: X25519Key(), remoteStatic: X25519Key().publicKey, psk: nil)
        XCTAssertThrowsError(try hs.readMessage2([UInt8](repeating: 0, count: 48)))
        _ = try hs.writeMessage1(payload: [])
        XCTAssertThrowsError(try hs.writeMessage1(payload: []))
    }

    func testRejectsShortMessage2() throws {
        var hs = try NoiseInitiator(prologue: [], localStatic: X25519Key(), remoteStatic: X25519Key().publicKey, psk: nil)
        _ = try hs.writeMessage1(payload: [])
        XCTAssertThrowsError(try hs.readMessage2([1, 2, 3]))
    }
}
