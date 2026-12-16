# ScreenBridge

ScreenBridge zeigt den Bildschirm deines iPhones live auf deinem Windows-PC – über das
Internet, auch wenn iPhone und PC in völlig verschiedenen Netzen sind (Mobilfunk, Firmen-WLAN,
NAT). Die Übertragung ist **Ende-zu-Ende-verschlüsselt**: Der Server dazwischen sieht nur
Chiffretext. Auf Windows braucht ScreenBridge **keine Installation und keine Admin-Rechte**.

```
iPhone (App + Broadcast-Extension) ──WSS──▶ Relay-Server (blind) ◀──WSS── Windows: screenbridge-viewer.exe
  H.264 (Hardware) + Noise-Verschlüsselung                               entschlüsselt, zeigt im Browser (Edge)
```

## Was geht – und was nicht

| Funktion | Stand |
|---|---|
| Bildschirmübertragung live (bis 60 fps, Qualität vom PC aus wählbar) | ✅ |
| Über das Internet, durch NAT/Firewalls (nur ausgehendes HTTPS nötig) | ✅ |
| Windows ohne Admin-Rechte, ohne Installation | ✅ |
| Ende-zu-Ende-Verschlüsselung, gekoppelte Geräte, Fingerabdruck-Vergleich | ✅ |
| Vollbild, Bildschirmfoto (PNG), Aufnahme (WebM), Drehung, Statistik | ✅ |
| Mehrere iPhones koppeln | ✅ |
| **Fernsteuerung (Tippen/Wischen vom PC aus)** | ❌ von iOS nicht erlaubt – siehe unten |
| Ton | ❌ noch nicht (ReplayKit liefert ihn; mögliche Erweiterung) |

**Warum keine Fernsteuerung?** iOS erlaubt Apps nicht, Berührungen systemweit auszulösen. Das
geht weder über den App Store noch per Sideloading – nur mit Jailbreak oder über Apples eigene
Werkzeuge. Ein möglicher Ausbau ohne Jailbreak wäre eine kleine Bluetooth-Brücke (z. B. ESP32),
die sich beim iPhone als Maus anmeldet (Bedienungshilfen → AssistiveTouch) und ihre Befehle
verschlüsselt vom PC bekommt. Das braucht Zusatzhardware in der Nähe des iPhones.

**Wichtig für die Sicherheit:** Die Übertragung kann nur am iPhone selbst gestartet werden
(iOS verlangt das bei jeder Übertragung und zeigt währenddessen eine rote Anzeige). Niemand kann
dein iPhone heimlich mitschauen.

## Schnellstart

1. **Relay-Server aufsetzen** (einmalig, z. B. kleiner VPS mit Domain) – [docs/SETUP.md](docs/SETUP.md#1-relay-server)
2. **Windows:** `screenbridge-viewer-windows-amd64.exe` herunterladen (aus den CI-Artefakten oder
   selbst bauen) und doppelklicken. Im Fenster unter *Einstellungen* Relay-Adresse und Token eintragen.
3. **iPhone:** App installieren – [docs/SETUP.md](docs/SETUP.md#3-iphone-app)
4. Am PC **„iPhone koppeln“**, in der iPhone-App **„PC koppeln“**, QR-Code scannen,
   Fingerabdruck auf beiden Geräten vergleichen, am PC bestätigen.
5. In der iPhone-App auf den Übertragungsknopf tippen → *ScreenBridge* → *Übertragung starten*.

## Projektaufbau

| Pfad | Inhalt |
|---|---|
| `cmd/relay`, `internal/relay` | Relay-Server (Go): leitet nur verschlüsselte Nachrichten weiter |
| `cmd/viewer`, `internal/viewer`, `internal/localui`, `web/` | Windows-Viewer (Go + Browser-UI mit WebCodecs) |
| `internal/proto`, `internal/session`, `internal/link` | Protokoll, Noise-Handshakes, Relay-Verbindung |
| `internal/store` | Schlüssel und Kopplungen (Windows: DPAPI-verschlüsselt) |
| `ios/` | iPhone-App, Broadcast-Extension, `ScreenBridgeKit` (Swift) |
| `cmd/phonesim`, `internal/phonesim` | iPhone-Simulator für Tests ohne iPhone |
| `deploy/` | Docker/Caddy-Deployment für den Relay |
| `docs/` | [Sicherheit](docs/SECURITY.md), [Protokoll](docs/PROTOCOL.md), [Einrichtung](docs/SETUP.md) |

## Tests

```bash
go test -race ./...                          # Relay, Viewer, Protokoll, Noise-Testvektoren
```

```bash
node --test web/test/proto.test.mjs          # Browser-Parser gegen dieselben Golden-Dateien
```

```bash
scripts/swift-test-linux.sh                  # Swift-Kit (Noise-Vektoren, Wire-Format) in Docker
```

```bash
scripts/interop.sh                           # Swift-iPhone ↔ Go-Viewer über echten Relay
```

Der Browser-End-to-End-Test (echtes H.264 durch Chromium, QR wird per Kamera-Ersatz gescannt)
und der iOS-Build laufen in der CI (`.github/workflows/ci.yml`).

## Lizenz

GPL-3.0, siehe [LICENSE](LICENSE).
