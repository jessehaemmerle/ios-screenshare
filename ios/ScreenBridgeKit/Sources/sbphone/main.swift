// A command-line "iPhone" built from ScreenBridgeKit, used by the Go interop
// test (internal/viewer/interop_test.go) to prove the Swift and Go sides
// speak the same protocol.
//
//   sbphone pair <qr> <state.json> <name>   prints "FINGERPRINT <fp>", pairs
//   sbphone stream <state.json> <frames>    streams deterministic test frames
import Foundation
import ScreenBridgeKit

struct State: Codable {
    var identity: [UInt8]
    var pairing: StoredPairing?
}

let queue = DispatchQueue(label: "sbphone")
let args = CommandLine.arguments
func die(_ msg: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("sbphone: \(msg)\n".utf8))
    exit(code)
}
func factory(_ url: URL, _ token: String) -> RelayConnection {
    #if os(Linux)
    return RawWebSocketConnection(url: url, token: token, queue: queue) // libcurl lacks WebSockets
    #else
    return WebSocketRelayConnection(url: url, token: token, queue: queue)
    #endif
}
func testFrame(_ key: Bool, _ i: Int) -> VideoFrame {
    VideoFrame(isKey: key, orientation: 1, timestampMicros: UInt64(i) * 33333 + 1, data: Array("frame-\(i)".utf8))
}

guard args.count >= 4 else { die("usage: sbphone pair <qr> <state> <name> | stream <state> <frames>", 64) }

switch args[1] {
case "pair":
    let code: PairingPayload
    do { code = try PairingPayload.parse(args[2]) } catch { die("bad code: \(error)") }
    let identity = X25519Key()
    print("FINGERPRINT \(fingerprint(publicKey: identity.publicKey))")
    fflush(stdout)
    var client: PairingClient?
    queue.async {
        client = PairingClient(code: code, deviceName: args.count > 4 ? args[4] : "Swift", identity: identity,
                               queue: queue, makeConnection: factory)
        client?.start(timeout: 60) { result in
            switch result {
            case .success(let p):
                let st = State(identity: identity.privateKey, pairing: p)
                do {
                    try JSONEncoder().encode(st).write(to: URL(fileURLWithPath: args[3]))
                } catch { die("save: \(error)") }
                print("PAIRED \(p.pcName)")
                exit(0)
            case .failure(let e):
                die("pairing failed: \(e)")
            }
        }
    }
    dispatchMain()

case "stream":
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: args[2])),
          let st = try? JSONDecoder().decode(State.self, from: data), let pairing = st.pairing,
          let identity = try? X25519Key(privateKey: st.identity), let count = Int(args[3]) else { die("bad state") }
    var session: PhoneSession? // keeps the session alive
    var started = false
    queue.async {
        let s = PhoneSession(pairing: pairing, identity: identity, info: Control(t: "info", name: "sbphone", model: "Linux", os: "swift"),
                             queue: queue, makeConnection: factory)
        s.onSessionStarted = {
            s.sendRecord(VideoConfig(width: 1280, height: 2770, avcC: [1, 0x64, 0, 0x1f, 0xff, 0xe1, 0, 0]).marshal())
            s.sendRecord(testFrame(true, 0).marshal())
            guard !started else { return }
            started = true
            for i in 1..<count {
                queue.asyncAfter(deadline: .now() + .milliseconds(33 * i)) { s.sendRecord(testFrame(false, i).marshal()) }
            }
            queue.asyncAfter(deadline: .now() + .milliseconds(33 * count + 1500)) {
                s.stop()
                print("STREAMED \(count)")
                exit(0)
            }
        }
        s.onControl = { c in print("CONTROL \(c.t)") }
        s.start()
        session = s
        _ = session
    }
    queue.asyncAfter(deadline: .now() + 30) { die("timeout", 2) }
    dispatchMain()

default:
    die("unknown command", 64)
}
