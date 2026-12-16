import ReplayKit
import SwiftUI

/// The system broadcast button, preset to our extension. Starting a
/// broadcast always requires this explicit user action (ReplayKit policy).
struct BroadcastPicker: UIViewRepresentable {
    func makeUIView(context: Context) -> RPSystemBroadcastPickerView {
        let v = RPSystemBroadcastPickerView(frame: CGRect(x: 0, y: 0, width: 52, height: 52))
        v.preferredExtension = (Bundle.main.bundleIdentifier ?? "") + ".BroadcastExtension"
        v.showsMicrophoneButton = false
        v.isAccessibilityElement = true
        v.accessibilityLabel = "Übertragung starten oder beenden"
        v.accessibilityTraits = .button
        return v
    }

    func updateUIView(_ uiView: RPSystemBroadcastPickerView, context: Context) {}
}
