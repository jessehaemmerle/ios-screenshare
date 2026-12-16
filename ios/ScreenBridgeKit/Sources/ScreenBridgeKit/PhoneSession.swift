import Foundation

/// What the phone stores after pairing with a PC.
public struct StoredPairing: Codable, Equatable {
    public let relay: String
    public let token: String
    public let pcName: String
    public let pcKey: [UInt8]
    public let room: [UInt8]
    public let pairedAt: Date

    public var id: String { encodeRoom(room) }
    public var pcFingerprint: String { fingerprint(publicKey: pcKey) }
}

public typealias ConnectionFactory = (_ url: URL, _ token: String) -> RelayConnection

/// Streams to the paired PC: keeps the relay room connected, runs a fresh
/// Noise IK handshake whenever the viewer (re)appears, and sends records.
/// Confined to `queue`: call every method on it.
public final class PhoneSession {
    public enum State: Equatable { case connecting, waitingForViewer, live }

    public var onState: ((State) -> Void)?
    /// A new authenticated viewer session started: send config + keyframe.
    public var onSessionStarted: (() -> Void)?
    /// Viewer commands other than ping (keyframe, quality).
    public var onControl: ((Control) -> Void)?

    public private(set) var state: State = .connecting {
        didSet { if state != oldValue { onState?(state) } }
    }

    private let pairing: StoredPairing
    private let identity: X25519Key
    private let info: Control
    private let queue: DispatchQueue
    private let makeConnection: ConnectionFactory
    private var conn: RelayConnection?
    private var initiator: NoiseInitiator?
    private var transport: Transport?
    private var reassembler = Reassembler()
    private var backoff: TimeInterval = 1
    private var stopped = false
    private var generation = 0
    private let handshakeRetry: TimeInterval
    private var handshakeAttempt = 0

    /// Above this many unsent bytes, callers should skip frames.
    public static let maxBuffered = 1_500_000

    /// - Parameter handshakeRetry: resend HS1 if no valid HS2 arrives in time.
    public init(pairing: StoredPairing, identity: X25519Key, info: Control, queue: DispatchQueue,
                handshakeRetry: TimeInterval = 5, makeConnection: @escaping ConnectionFactory) {
        self.handshakeRetry = handshakeRetry
        self.pairing = pairing
        self.identity = identity
        self.info = info
        self.queue = queue
        self.makeConnection = makeConnection
    }

    public var isLive: Bool { transport != nil }

    /// A handshake was sent and no valid reply has arrived yet.
    var awaitingHandshake: Bool { initiator != nil }

    /// True when a frame can be sent without growing the send buffer.
    public var canSendFrame: Bool { isLive && (conn?.bufferedBytes ?? .max) < Self.maxBuffered }

    public func start() {
        stopped = false
        connect()
    }

    public func stop(reason: String = "stopped") {
        if isLive, let rec = try? Control(t: "bye", reason: reason).marshal() { sendRecord(rec) }
        stopped = true
        generation += 1
        conn?.close()
        conn = nil
        transport = nil
    }

    private func connect() {
        guard !stopped else { return }
        let url: URL
        do {
            url = try connectURL(relay: pairing.relay, room: pairing.room, role: "phone")
        } catch {
            return
        }
        generation += 1
        let gen = generation
        let c = makeConnection(url, pairing.token)
        c.onMessage = { [weak self] m in
            guard let self, self.generation == gen else { return }
            self.backoff = 1
            self.handle(m)
        }
        c.onClose = { [weak self] _ in
            guard let self, self.generation == gen else { return }
            self.reconnectLater()
        }
        conn = c
        state = .connecting
        c.connect()
    }

    private func reconnectLater() {
        conn = nil
        transport = nil
        initiator = nil
        guard !stopped else { return }
        state = .connecting
        let delay = backoff
        backoff = min(backoff * 2, 30)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in self?.connect() }
    }

    private func dropConnection() {
        generation += 1
        conn?.close()
        reconnectLater()
    }

    private func handle(_ m: RelayMessage) {
        switch m {
        case .presence(true):
            transport = nil
            state = .waitingForViewer
            startHandshake()
        case .presence(false):
            transport = nil
            initiator = nil
            state = .waitingForViewer
        case .binary(let b):
            guard let kind = b.first.flatMap(EnvelopeKind.init(rawValue:)) else { return }
            let payload = Array(b.dropFirst())
            switch kind {
            case .sessionHS2:
                // readMessage2 works on a copy: a forged or stale HS2 leaves the
                // pending handshake intact for the genuine reply.
                guard var ini = initiator, let (_, t) = try? ini.readMessage2(payload) else { return }
                initiator = nil
                transport = t
                reassembler = Reassembler()
                state = .live
                if let rec = try? info.marshal() { sendRecord(rec) }
                onSessionStarted?()
            case .transport:
                guard let t = transport else { return }
                do {
                    let pt = try t.open(payload)
                    guard let rec = try reassembler.add(pt) else { return }
                    guard let c = try? Control.parse(rec) else { return }
                    if c.t == "ping" {
                        if let pong = try? Control(t: "pong", id: c.id).marshal() { sendRecord(pong) }
                    } else {
                        onControl?(c)
                    }
                } catch {
                    dropConnection() // tampering or desync: start over with a new handshake
                }
            default:
                return
            }
        }
    }

    private func startHandshake() {
        do {
            var ini = try NoiseInitiator(mode: .session, room: pairing.room, localStatic: identity,
                                         remoteStatic: pairing.pcKey, psk: nil)
            let m1 = try ini.writeMessage1(payload: [])
            initiator = ini
            conn?.send([EnvelopeKind.sessionHS1.rawValue] + m1)
        } catch {
            dropConnection()
            return
        }
        handshakeAttempt += 1
        let attempt = handshakeAttempt, gen = generation
        queue.asyncAfter(deadline: .now() + handshakeRetry) { [weak self] in
            guard let self, self.generation == gen, self.handshakeAttempt == attempt,
                  self.initiator != nil, self.transport == nil else { return }
            self.startHandshake() // no valid HS2 arrived: try again
        }
    }

    /// Encrypts and sends one record (config, frame or control).
    public func sendRecord(_ rec: [UInt8]) {
        guard let t = transport, let c = conn else { return }
        do {
            for chunk in splitRecord(rec) {
                c.send([EnvelopeKind.transport.rawValue] + (try t.seal(chunk)))
            }
        } catch {
            dropConnection()
        }
    }
}

/// Performs pairing (Noise IKpsk1) from a scanned QR code.
public final class PairingClient {
    public enum PairingError: Error { case rejected, timeout, badResponse }

    private let code: PairingPayload
    private let name: String
    private let identity: X25519Key
    private let queue: DispatchQueue
    private let makeConnection: ConnectionFactory
    private var conn: RelayConnection?
    private var initiator: NoiseInitiator?
    private var completion: ((Result<StoredPairing, Error>) -> Void)?

    public init(code: PairingPayload, deviceName: String, identity: X25519Key, queue: DispatchQueue,
                makeConnection: @escaping ConnectionFactory) {
        self.code = code
        self.name = deviceName
        self.identity = identity
        self.queue = queue
        self.makeConnection = makeConnection
    }

    /// Runs on `queue`; completion is called exactly once on `queue`.
    public func start(timeout: TimeInterval = 300, completion: @escaping (Result<StoredPairing, Error>) -> Void) {
        self.completion = completion
        do {
            let room = pairingRoom(psk: code.psk)
            let url = try connectURL(relay: code.relay, room: room, role: "phone")
            initiator = try NoiseInitiator(mode: .pairing, room: room, localStatic: identity,
                                           remoteStatic: code.pcKey, psk: code.psk)
            let c = makeConnection(url, code.token)
            c.onMessage = { [weak self] in self?.handle($0) }
            c.onClose = { [weak self] err in self?.finish(.failure(err ?? PairingError.rejected)) }
            conn = c
            c.connect()
            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in self?.finish(.failure(PairingError.timeout)) }
        } catch {
            finish(.failure(error))
        }
    }

    public func cancel() { finish(.failure(CancellationError())) }

    private var sent = false

    private func handle(_ m: RelayMessage) {
        switch m {
        case .presence(true) where !sent:
            do {
                let req = try JSONEncoder().encode(PairingRequest(name: name))
                guard var ini = initiator else { return }
                let m1 = try ini.writeMessage1(payload: [UInt8](req))
                initiator = ini
                conn?.send([EnvelopeKind.pairHS1.rawValue] + m1)
                sent = true
            } catch {
                finish(.failure(error))
            }
        case .presence(false) where sent:
            finish(.failure(PairingError.rejected))
        case .binary(let b) where sent && b.first == EnvelopeKind.pairHS2.rawValue:
            do {
                guard var ini = initiator else { return }
                let (payload, _) = try ini.readMessage2(Array(b.dropFirst()))
                let acc = try JSONDecoder().decode(PairingAccept.self, from: Data(payload))
                try validateName(acc.name)
                let room = try decodeRoom(acc.room)
                finish(.success(StoredPairing(relay: code.relay, token: code.token, pcName: acc.name,
                                              pcKey: code.pcKey, room: room, pairedAt: Date())))
            } catch {
                finish(.failure(PairingError.badResponse))
            }
        default:
            return
        }
    }

    private func finish(_ r: Result<StoredPairing, Error>) {
        guard let done = completion else { return }
        completion = nil
        conn?.close()
        conn = nil
        done(r)
    }
}
