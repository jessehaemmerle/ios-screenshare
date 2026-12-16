import ScreenBridgeKit
import SwiftUI

struct ContentView: View {
    @EnvironmentObject private var model: AppModel
    @State private var scanning = false
    @State private var run: PairingRun?
    @State private var pendingUnpair: StoredPairing?

    var body: some View {
        NavigationStack {
            List {
                if model.pairings.isEmpty {
                    Section {
                        Text("Starte ScreenBridge auf deinem PC, klicke dort auf „iPhone koppeln“ und scanne den Code.")
                            .foregroundStyle(.secondary)
                        Button("PC koppeln") { scanning = true }
                    }
                } else {
                    Section {
                        ForEach(model.pairings, id: \.id) { p in
                            Button { model.select(p) } label: { row(p) }
                                .swipeActions {
                                    Button("Entkoppeln", role: .destructive) { pendingUnpair = p }
                                }
                        }
                    } header: {
                        Text("Übertragen an")
                    } footer: {
                        Text("Zum Entkoppeln nach links wischen.")
                    }
                    Section {
                        HStack(spacing: 16) {
                            BroadcastPicker()
                                .frame(width: 52, height: 52)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Übertragung starten").font(.headline)
                                Text("Tippe auf den Knopf, wähle ScreenBridge und dann „Übertragung starten“. Beenden über die rote Anzeige oben.")
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
                Section {
                    LabeledContent("Fingerabdruck", value: model.phoneFingerprint)
                        .font(.body.monospaced())
                } header: {
                    Text("Dieses iPhone")
                } footer: {
                    Text("Der PC zeigt beim Koppeln denselben Code. Stimmt er nicht überein, lehne die Kopplung am PC ab.")
                }
            }
            .navigationTitle("ScreenBridge")
            .toolbar {
                Button { scanning = true } label: { Label("PC koppeln", systemImage: "plus") }
            }
            .sheet(isPresented: $scanning) {
                ScannerSheet { code in
                    scanning = false
                    run = model.pair(code: code)
                }
            }
            .sheet(item: Binding(get: { run.map(Identified.init) }, set: { if $0 == nil { run = nil } })) { item in
                PairingSheet(run: item.run, fingerprint: model.phoneFingerprint) { run = nil }
            }
            .confirmationDialog("PC entkoppeln?", isPresented: Binding(get: { pendingUnpair != nil }, set: { if !$0 { pendingUnpair = nil } }),
                                titleVisibility: .visible, presenting: pendingUnpair) { p in
                Button("„\(p.pcName)“ entkoppeln", role: .destructive) { model.unpair(p) }
            } message: { _ in
                Text("Danach kann dieses iPhone nicht mehr an den PC übertragen, bis du es neu koppelst. Entferne das iPhone auch in der PC-App.")
            }
            .alert("Fehler", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(model.errorMessage ?? "")
            }
        }
    }

    private func row(_ p: StoredPairing) -> some View {
        HStack {
            Image(systemName: "desktopcomputer").foregroundStyle(.tint)
            VStack(alignment: .leading) {
                Text(p.pcName).foregroundStyle(.primary)
                Text(p.pcFingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            Spacer()
            if p.id == model.selectedID {
                Image(systemName: "checkmark").foregroundStyle(.tint).accessibilityLabel("Ausgewählt")
            }
        }
        .contentShape(Rectangle())
        .frame(minHeight: 44)
    }
}

private struct Identified: Identifiable {
    let run: PairingRun
    var id: ObjectIdentifier { ObjectIdentifier(run) }
}

struct PairingSheet: View {
    @ObservedObject var run: PairingRun
    let fingerprint: String
    let close: () -> Void

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                switch run.phase {
                case .waiting:
                    ProgressView()
                    Text("Bestätige die Kopplung auf „\(run.code.pcName)“.").font(.headline).multilineTextAlignment(.center)
                    Text("Der PC muss diesen Code anzeigen:").foregroundStyle(.secondary)
                    Text(fingerprint).font(.title2.monospaced()).accessibilityLabel("Fingerabdruck \(fingerprint)")
                case .done(let name):
                    Image(systemName: "checkmark.circle.fill").font(.system(size: 48)).foregroundStyle(.green)
                    Text("Mit „\(name)“ gekoppelt.").font(.headline)
                case .failed(let msg):
                    Image(systemName: "xmark.octagon.fill").font(.system(size: 48)).foregroundStyle(.red)
                    Text(msg).multilineTextAlignment(.center)
                }
            }
            .padding()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle("PC koppeln")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if run.phase == .waiting {
                        Button("Abbrechen") { run.cancel(); close() }
                    } else {
                        Button("Fertig") { close() }
                    }
                }
            }
        }
        .interactiveDismissDisabled(run.phase == .waiting)
    }
}
