import XCTest
@testable import ScreenBridgeKit

final class PairingTests: XCTestCase {
    func testParsesGoldenPairingCode() throws {
        let p = try PairingPayload.parse(try Fixtures.text("golden/pairing.txt"))
        XCTAssertEqual(p.relay, "wss://relay.example.com")
        XCTAssertEqual(p.token, "tok_ABCdef0123456789-_abcdefghijklmnop")
        XCTAssertEqual(p.pcName, "Jesse-PC")
        XCTAssertEqual(p.pcKey, Fixtures.seq(32))
        XCTAssertEqual(p.psk, Array(Fixtures.seq(64)[32...]))
        XCTAssertEqual(pairingRoom(psk: p.psk).hex, try Fixtures.text("golden/pairing_room.hex"))
    }

    private func encode(_ json: String) -> String {
        "SB1:" + Base64URL.encode(Array(json.utf8))
    }

    private func json(relay: String = "wss://relay.example.com", token: String = "t", name: String = "PC",
                      key: [UInt8] = Fixtures.seq(32), psk: [UInt8] = Fixtures.seq(32)) -> String {
        let body: [String: Any] = ["v": 1, "r": relay, "t": token, "n": name,
                                   "k": Base64URL.encode(key), "p": Base64URL.encode(psk)]
        let data = try! JSONSerialization.data(withJSONObject: body)
        return String(decoding: data, as: UTF8.self)
    }

    func testRejectsHostileCodes() {
        let bad: [String: String] = [
            "prefix": "SB2:abc",
            "base64": "SB1:***",
            "json": "SB1:" + Base64URL.encode(Array("hello".utf8)),
            "http": encode(json(relay: "http://relay.example.com")),
            "ws remote": encode(json(relay: "ws://relay.example.com")),
            "userinfo": encode(json(relay: "wss://u:p@relay.example.com")),
            "query": encode(json(relay: "wss://relay.example.com/?x=1")),
            "zero key": encode(json(key: [UInt8](repeating: 0, count: 32))),
            "short psk": encode(json(psk: [1, 2, 3])),
            "control name": encode(json(name: "PC\u{0}x")),
            "long name": encode(json(name: String(repeating: "x", count: 65))),
            "long": "SB1:" + String(repeating: "A", count: 2048),
        ]
        for (name, code) in bad {
            XCTAssertThrowsError(try PairingPayload.parse(code), name)
        }
        XCTAssertNoThrow(try PairingPayload.parse(encode(json(relay: "ws://127.0.0.1:8080"))))
    }

    func testRoomEncoding() throws {
        let r = Fixtures.seq(32)
        XCTAssertEqual(try decodeRoom(encodeRoom(r)), r)
        XCTAssertThrowsError(try decodeRoom("abc"))
    }

    func testRelayURLIsBuiltWithoutSecretsInQuery() throws {
        let url = try connectURL(relay: "wss://relay.example.com/base", room: Fixtures.seq(32), role: "phone")
        XCTAssertEqual(url.absoluteString, "wss://relay.example.com/base/v1/connect?room=\(encodeRoom(Fixtures.seq(32)))&role=phone")
    }
}

final class NameTests: XCTestCase {
    // Review M6/M8: names are cut by UTF-8 bytes (the PC's limit) and
    // stripped of control/format characters before they are sent.
    func testSanitizeName() {
        XCTAssertEqual(sanitizeName(String(repeating: "ä", count: 40), fallback: "iPhone"), String(repeating: "ä", count: 32))
        XCTAssertEqual(sanitizeName("  iPhone\u{202E}  ", fallback: "iPhone"), "iPhone")
        XCTAssertEqual(sanitizeName("\u{200B}", fallback: "iPhone"), "iPhone")
        XCTAssertNoThrow(try validateName(sanitizeName(String(repeating: "😀", count: 30), fallback: "x")))
        XCTAssertThrowsError(try validateName("a\u{200B}b"))
    }
}
