import XCTest
@testable import ScreenBridgeKit

final class FakeConnection: RelayConnection {
    var onMessage: ((RelayMessage) -> Void)?
    var onClose: ((Error?) -> Void)?
    var bufferedBytes = 0
    var sent: [[UInt8]] = []
    var connected = false
    var closed = false
    func connect() { connected = true }
    func send(_ bytes: [UInt8]) { sent.append(bytes) }
    func close() { closed = true }
}

final class PhoneSessionTests: XCTestCase {
    let queue = DispatchQueue(label: "test")

    private func makeSession() -> (PhoneSession, () -> FakeConnection?) {
        var last: FakeConnection?
        let pairing = StoredPairing(relay: "wss://relay.example.com", token: "tok", pcName: "PC",
                                    pcKey: X25519Key().publicKey, room: Fixtures.seq(32), pairedAt: Date())
        let s = PhoneSession(pairing: pairing, identity: X25519Key(), info: Control(t: "info", name: "iPhone"),
                             queue: queue) { url, token in
            XCTAssertEqual(token, "tok")
            XCTAssertTrue(url.absoluteString.hasSuffix("role=phone"))
            let c = FakeConnection()
            last = c
            return c
        }
        return (s, { last })
    }

    func testViewerPresenceStartsHandshake() {
        queue.sync {
            let (s, conn) = makeSession()
            s.start()
            XCTAssertEqual(conn()?.connected, true)
            conn()?.onMessage?(.presence(true))
            XCTAssertEqual(s.state, .waitingForViewer)
            let m1 = conn()!.sent.last!
            XCTAssertEqual(m1.first, EnvelopeKind.sessionHS1.rawValue)
            XCTAssertEqual(m1.count, 1 + 32 + 48 + 16) // kind | e | enc(s) | enc(empty payload)
            XCTAssertFalse(s.isLive)
        }
    }

    func testForgedHandshakeReplyIsIgnored() {
        queue.sync {
            let (s, conn) = makeSession()
            s.start()
            conn()?.onMessage?(.presence(true))
            conn()?.onMessage?(.binary([EnvelopeKind.sessionHS2.rawValue] + [UInt8](repeating: 7, count: 48)))
            XCTAssertFalse(s.isLive)
            XCTAssertFalse(s.canSendFrame)
        }
    }

    func testTransportBeforeSessionAndJunkAreIgnored() {
        queue.sync {
            let (s, conn) = makeSession()
            s.start()
            conn()?.onMessage?(.binary([]))
            conn()?.onMessage?(.binary([0x99, 1, 2]))
            conn()?.onMessage?(.binary([EnvelopeKind.transport.rawValue, 1, 2, 3]))
            XCTAssertFalse(s.isLive)
            XCTAssertEqual(conn()?.closed, false)
        }
    }

    func testStopClosesWithoutReconnect() {
        queue.sync {
            let (s, conn) = makeSession()
            s.start()
            let first = conn()
            s.stop()
            XCTAssertEqual(first?.closed, true)
            first?.onClose?(nil)
        }
        let exp = expectation(description: "no reconnect")
        exp.isInverted = true
        queue.asyncAfter(deadline: .now() + 1.5) { }
        wait(for: [exp], timeout: 1.6)
    }
}
