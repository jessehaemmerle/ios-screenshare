import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// What arrives from the relay.
public enum RelayMessage {
    case presence(Bool)
    case binary([UInt8])
}

/// A connection to one relay room. All callbacks are delivered on the
/// queue the connection was created with.
public protocol RelayConnection: AnyObject {
    var onMessage: ((RelayMessage) -> Void)? { get set }
    var onClose: ((Error?) -> Void)? { get set }
    /// Bytes handed to the network layer but not yet sent.
    var bufferedBytes: Int { get }
    func connect()
    func send(_ bytes: [UInt8])
    func close()
}

/// RelayConnection over URLSessionWebSocketTask, using the async API that
/// exists on both Apple platforms and Linux (so the interop tests exercise the
/// same code the iPhone runs). The access token travels in the Authorization
/// header; URLSession sends no Origin header.
public final class WebSocketRelayConnection: RelayConnection {
    public var onMessage: ((RelayMessage) -> Void)?
    public var onClose: ((Error?) -> Void)?
    public private(set) var bufferedBytes = 0

    private let url: URL
    private let token: String
    private let queue: DispatchQueue
    private var session: URLSession?
    private var task: URLSessionWebSocketTask?
    private var pingTimer: DispatchSourceTimer?
    private var sendChain: Task<Void, Never>?
    private var closed = false

    public init(url: URL, token: String, queue: DispatchQueue) {
        self.url = url
        self.token = token
        self.queue = queue
    }

    public func connect() {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 15)
        if !token.isEmpty { req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let s = URLSession(configuration: .ephemeral)
        let t = s.webSocketTask(with: req)
        t.maximumMessageSize = Limits.maxNoiseMessage + 64
        session = s
        task = t
        t.resume()
        Task { [weak self] in await self?.receiveLoop(t) }
        startPing()
    }

    private func receiveLoop(_ t: URLSessionWebSocketTask) async {
        while true {
            let msg: URLSessionWebSocketTask.Message
            do {
                msg = try await t.receive()
            } catch {
                queue.async { [weak self] in self?.fail(error) }
                return
            }
            queue.async { [weak self] in
                guard let self, !self.closed else { return }
                switch msg {
                case .data(let d):
                    self.onMessage?(.binary([UInt8](d)))
                case .string(let s):
                    if let present = Self.parsePresence(s) { self.onMessage?(.presence(present)) }
                @unknown default:
                    break
                }
            }
        }
    }

    static func parsePresence(_ s: String) -> Bool? {
        struct Hint: Decodable { let t: String; let present: Bool? }
        guard let h = try? JSONDecoder().decode(Hint.self, from: Data(s.utf8)), h.t == "peer" else { return nil }
        return h.present ?? false
    }

    /// Sends are chained so they reach the socket in call order (Noise
    /// transport nonces require in-order delivery).
    public func send(_ bytes: [UInt8]) {
        guard let t = task, !closed else { return }
        bufferedBytes += bytes.count
        let previous = sendChain
        sendChain = Task { [weak self, queue] in
            await previous?.value
            var failure: Error?
            do { try await t.send(.data(Data(bytes))) } catch { failure = error }
            queue.async {
                guard let self else { return }
                self.bufferedBytes -= bytes.count
                if let failure { self.fail(failure) }
            }
        }
    }

    /// Detects silently dead paths (network change, NAT timeout).
    private func startPing() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in
            guard let self, let t = self.task else { return }
            let deadline = DispatchWorkItem { [weak self] in self?.fail(URLError(.timedOut)) }
            self.queue.asyncAfter(deadline: .now() + 10, execute: deadline)
            t.sendPing { _ in deadline.cancel() }
        }
        timer.resume()
        pingTimer = timer
    }

    private func fail(_ error: Error?) {
        guard !closed else { return }
        shutdown()
        onClose?(error)
    }

    private func shutdown() {
        closed = true
        pingTimer?.cancel()
        pingTimer = nil
        task?.cancel(with: .normalClosure, reason: nil)
        session?.invalidateAndCancel()
        task = nil
        session = nil
    }

    public func close() {
        guard !closed else { return }
        shutdown()
    }
}
