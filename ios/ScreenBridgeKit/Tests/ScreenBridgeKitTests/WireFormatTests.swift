import XCTest
@testable import ScreenBridgeKit

/// Checks the Swift wire format against the golden files written by Go.
final class WireFormatTests: XCTestCase {
    func testVideoConfigMatchesGolden() throws {
        let cfg = VideoConfig(width: 1280, height: 2770, avcC: [1, 0x64, 0, 0x1f, 0xff, 0xe1, 0, 4, 0x67, 0x64, 0, 0x1f])
        XCTAssertEqual(cfg.marshal(), [UInt8](try Fixtures.data("golden/videoconfig.bin")))
    }

    func testVideoFrameMatchesGolden() throws {
        let f = VideoFrame(isKey: true, orientation: 6, timestampMicros: 1_234_567_890_123, data: Fixtures.seq(300))
        XCTAssertEqual(f.marshal(), [UInt8](try Fixtures.data("golden/videoframe.bin")))
    }

    func testParsesGoldenControl() throws {
        let c = try Control.parse([UInt8](try Fixtures.data("golden/control_quality.bin")))
        XCTAssertEqual(c.t, "quality")
        XCTAssertEqual(c.maxDim, 1280)
        XCTAssertEqual(c.fps, 30)
        XCTAssertEqual(c.kbps, 3000)
    }

    func testControlRejectsGarbage() {
        XCTAssertThrowsError(try Control.parse([]))
        XCTAssertThrowsError(try Control.parse([RecordType.control.rawValue, UInt8(ascii: "{")]))
        XCTAssertThrowsError(try Control.parse([RecordType.control.rawValue] + Array("{}".utf8)))
        XCTAssertThrowsError(try Control.parse([RecordType.videoFrame.rawValue] + Array(#"{"t":"x"}"#.utf8)))
        XCTAssertThrowsError(try Control.parse([RecordType.control.rawValue] + [UInt8](repeating: 0x20, count: 20_000)))
    }

    func testControlRoundTrip() throws {
        let rec = try Control(t: "pong", id: 42).marshal()
        let back = try Control.parse(rec)
        XCTAssertEqual(back.t, "pong")
        XCTAssertEqual(back.id, 42)
    }

    func testChunksMatchGolden() throws {
        let chunks = splitRecord(Fixtures.seq(150_000))
        XCTAssertEqual(chunks.count, 3)
        XCTAssertTrue(chunks.allSatisfy { $0.count <= Limits.maxChunkPlaintext })
        XCTAssertEqual(Array(chunks.joined()), [UInt8](try Fixtures.data("golden/chunks_150000.bin")))

        var r = Reassembler()
        XCTAssertNil(try r.add(chunks[0]))
        XCTAssertNil(try r.add(chunks[1]))
        XCTAssertEqual(try r.add(chunks[2]), Fixtures.seq(150_000))
    }

    func testReassemblerRejectsAbuse() {
        var r = Reassembler(maxRecord: 100_000)
        let part = [UInt8(0)] + [UInt8](repeating: 1, count: Limits.maxChunkPayload)
        XCTAssertNoThrow(try r.add(part))
        XCTAssertThrowsError(try r.add(part))
        var r2 = Reassembler()
        XCTAssertThrowsError(try r2.add([]))
        XCTAssertThrowsError(try r2.add([0x02, 1]))
        XCTAssertThrowsError(try r2.add([chunkFinal]))
        XCTAssertThrowsError(try r2.add([UInt8](repeating: 0, count: Limits.maxChunkPlaintext + 1)))
    }

    func testPrologueMatchesGolden() throws {
        let p = prologue(mode: .session, room: Fixtures.seq(32))
        XCTAssertEqual(p.hex, try Fixtures.text("golden/prologue_session.hex"))
    }

    func testFingerprintMatchesGolden() throws {
        XCTAssertEqual(fingerprint(publicKey: Fixtures.seq(32)), try Fixtures.text("golden/fingerprint.txt"))
    }
}
