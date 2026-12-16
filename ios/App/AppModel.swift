import Foundation
import ScreenBridgeKit
import UIKit

/// App state: identity, pairings and the PC the next broadcast goes to.
@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var pairings: [StoredPairing] = []
    @Published private(set) var selectedID: String?
    @Published private(set) var phoneFingerprint = ""
    @Published var errorMessage: String?

    private let store: SharedStore?
    private let identity: X25519Key?

    init() {
        var s: SharedStore?
        var id: X25519Key?
        do {
            let st = try SharedStore()
            let key = try st.identity()
            pairings = try st.pairings().sorted { $0.pairedAt < $1.pairedAt }
            selectedID = try st.activePairing()?.id
            phoneFingerprint = fingerprint(publicKey: key.publicKey)
            s = st
            id = key
        } catch {
            errorMessage = "Der Schlüsselbund ist nicht verfügbar (\(error)). Entsperre das iPhone und starte die App neu."
        }
        store = s
        identity = id
    }

    func select(_ p: StoredPairing) {
        selectedID = p.id
        try? store?.setSelectedPairingID(p.id)
    }

    func unpair(_ p: StoredPairing) {
        pairings.removeAll { $0.id == p.id }
        persist()
        if selectedID == p.id {
            selectedID = pairings.last?.id
            try? store?.setSelectedPairingID(selectedID)
        }
    }

    private func persist() {
        do { try store?.savePairings(pairings) } catch { errorMessage = "Speichern fehlgeschlagen: \(error)" }
    }

    /// Runs the pairing handshake for a scanned code.
    func pair(code: PairingPayload) -> PairingRun? {
        guard let identity else { return nil }
        return PairingRun(code: code, identity: identity, deviceName: UIDevice.current.name) { [weak self] result in
            guard let self, case .success(let p) = result else { return }
            self.pairings.removeAll { $0.pcKey == p.pcKey } // re-pairing replaces the old entry
            self.pairings.append(p)
            self.persist()
            self.select(p)
        }
    }
}

/// One pairing attempt, observable by the pairing sheet.
@MainActor
final class PairingRun: ObservableObject {
    enum Phase: Equatable { case waiting, done(String), failed(String) }

    @Published private(set) var phase: Phase = .waiting
    let code: PairingPayload
    private let queue = DispatchQueue(label: "screenbridge.pairing")
    private var client: PairingClient?

    init(code: PairingPayload, identity: X25519Key, deviceName: String,
         onFinish: @escaping (Result<StoredPairing, Error>) -> Void) {
        self.code = code
        let name = sanitizeName(deviceName, fallback: "iPhone") // 64 UTF-8 bytes, like the PC checks
        queue.async { [queue] in
            let c = PairingClient(code: code, deviceName: name, identity: identity, queue: queue) { url, token in
                WebSocketRelayConnection(url: url, token: token, queue: queue)
            }
            c.start { result in
                Task { @MainActor [weak self] in
                    switch result {
                    case .success(let p): self?.phase = .done(p.pcName)
                    case .failure(PairingClient.PairingError.rejected): self?.phase = .failed("Die Kopplung wurde am PC abgelehnt.")
                    case .failure(PairingClient.PairingError.timeout): self?.phase = .failed("Der PC hat nicht rechtzeitig bestätigt. Starte die Kopplung am PC neu.")
                    case .failure(let e): self?.phase = .failed("Kopplung fehlgeschlagen: \(e.localizedDescription)")
                    }
                    onFinish(result)
                }
            }
            Task { @MainActor [weak self] in self?.client = c }
        }
    }

    func cancel() {
        let c = client
        queue.async { c?.cancel() }
    }
}
