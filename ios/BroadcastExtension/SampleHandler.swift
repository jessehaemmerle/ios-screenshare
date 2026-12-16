import CoreMedia
import ReplayKit
import ScreenBridgeKit
import UIKit

/// ReplayKit broadcast upload extension: encodes the screen and streams it,
/// end-to-end encrypted, to the paired PC. iOS shows the red status indicator
/// for the whole broadcast and only the user can start it.
final class SampleHandler: RPBroadcastSampleHandler {
    private let queue = DispatchQueue(label: "screenbridge.broadcast", qos: .userInteractive)
    private var session: PhoneSession?
    private var encoder: H264Encoder?
    private var config: VideoConfig?
    private var idleTimer: DispatchSourceTimer?
    private var lastLive = Date()

    // Frame admission (touched from ReplayKit's thread).
    private let gate = NSLock()
    private var pending = false
    private var lastAdmitted: CFTimeInterval = 0
    private var minInterval: CFTimeInterval = 1.0 / 30

    /// Stop when no viewer has been connected for this long.
    private let idleLimit: TimeInterval = 10 * 60

    private func fail(_ message: String) {
        finishBroadcastWithError(NSError(domain: "ScreenBridge", code: 1, userInfo: [NSLocalizedDescriptionKey: message]))
    }

    override func broadcastStarted(withSetupInfo setupInfo: [String: NSObject]?) {
        let pairing: StoredPairing
        let identity: X25519Key
        do {
            let store = try SharedStore()
            guard let p = try store.activePairing() else {
                fail("Kein PC gekoppelt. Öffne ScreenBridge und kopple zuerst deinen PC.")
                return
            }
            pairing = p
            identity = try store.identity()
        } catch {
            fail("ScreenBridge kann seine Schlüssel nicht lesen. Entsperre das iPhone und versuche es erneut.")
            return
        }

        queue.async { [self] in
            let enc = H264Encoder(settings: EncoderSettings(), queue: queue)
            let info = Control(t: "info", name: nil, model: Self.modelIdentifier(), os: "iOS \(UIDevice.current.systemVersion)")
            let s = PhoneSession(pairing: pairing, identity: identity, info: info, queue: queue) { [queue] url, token in
                WebSocketRelayConnection(url: url, token: token, queue: queue)
            }
            enc.onConfig = { [weak self] c in
                self?.config = c
                s.sendRecord(c.marshal())
            }
            enc.onFrame = { f in s.sendRecord(f.marshal()) }
            s.onSessionStarted = { [weak self] in
                if let c = self?.config { s.sendRecord(c.marshal()) }
                enc.requestKeyframe()
            }
            s.onControl = { [weak self] c in self?.handle(c) }
            s.onState = { [weak self] st in if st == .live { self?.lastLive = Date() } }
            encoder = enc
            session = s
            s.start()
            startIdleTimer()
        }
    }

    private func handle(_ c: Control) {
        guard let encoder else { return }
        switch c.t {
        case "keyframe":
            encoder.requestKeyframe()
        case "quality":
            var s = encoder.settings
            s.apply(c)
            encoder.update(s)
            gate.lock()
            minInterval = 1.0 / Double(s.fps)
            gate.unlock()
        default:
            break
        }
    }

    private func startIdleTimer() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 30, repeating: 30)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            if self.session?.isLive == true {
                self.lastLive = Date()
            } else if Date().timeIntervalSince(self.lastLive) > self.idleLimit {
                self.fail("Kein PC hat zugesehen. Die Übertragung wurde nach 10 Minuten beendet.")
            }
        }
        t.resume()
        idleTimer = t
    }

    override func processSampleBuffer(_ sampleBuffer: CMSampleBuffer, with type: RPSampleBufferType) {
        guard type == .video, let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        // Admit at most one frame in flight and at most `fps` per second;
        // everything else is dropped here, before costing memory or CPU.
        let now = CACurrentMediaTime()
        gate.lock()
        if pending || now - lastAdmitted < minInterval {
            gate.unlock()
            return
        }
        pending = true
        lastAdmitted = now
        gate.unlock()

        let orientation = (CMGetAttachment(sampleBuffer, key: RPVideoSampleOrientationKey as CFString, attachmentModeOut: nil) as? NSNumber)?.uint8Value ?? 1
        queue.async { [self] in
            defer {
                gate.lock()
                pending = false
                gate.unlock()
            }
            // Only encode while a viewer is connected and the network keeps up.
            guard let session, session.canSendFrame, let encoder else { return }
            encoder.encode(pixelBuffer, orientation: (1...8).contains(orientation) ? orientation : 1)
        }
    }

    override func broadcastFinished() {
        queue.sync {
            idleTimer?.cancel()
            session?.stop(reason: "finished")
            encoder?.teardown()
            session = nil
            encoder = nil
        }
    }

    private static func modelIdentifier() -> String {
        var info = utsname()
        uname(&info)
        return withUnsafeBytes(of: &info.machine) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
