# ScreenBridge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** iPhone-Bildschirm Ende-zu-Ende-verschlüsselt über ein blindes Relay auf einem Windows-PC (ohne Admin) anzeigen.

**Architecture:** ReplayKit-Extension kodiert H.264 (VideoToolbox), verschlüsselt mit Noise und sendet über WSS an ein Go-Relay; eine portable Go-Viewer-`.exe` entschlüsselt und reicht Frames über einen geschützten Loopback-WebSocket an eine Browser-UI (WebCodecs) weiter.

**Tech Stack:** Go 1.24 (`github.com/coder/websocket`, `github.com/flynn/noise`, `golang.org/x/crypto`, `golang.org/x/sys`, `rsc.io/qr`), Vanilla JS (keine Abhängigkeiten), Swift 5.9+/iOS 16 (nur Apple-Frameworks; `swift-crypto` nur für Linux-Tests), XcodeGen, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-16-ios-screenshare-design.md`

## Global Constraints

- Noise-Protokollnamen exakt: `Noise_IKpsk1_25519_AESGCM_SHA256` (Kopplung), `Noise_IK_25519_AESGCM_SHA256` (Sitzung). iPhone ist immer Initiator.
- Prolog = `"ScreenBridge/1"` ‖ Modus-Byte (`0x01` Sitzung, `0x02` Kopplung) ‖ 32-Byte-Raum-ID.
- Max. Noise-Nachricht 65 535 B; Relay-Max. Binärnachricht 66 000 B; Reassemblierung max. 8 MiB.
- Kopplung: `psk` 32 B, gültig 5 min, einmalig, Bestätigung am PC erforderlich.
- Viewer lauscht nur auf `127.0.0.1` (Standard-Port 47800), keine Admin-Rechte, keine eingehenden Verbindungen von außen.
- Kein Klartext-`ws://` zum Relay außer mit explizitem Dev-Flag.
- Keine Logs von Inhalten, Schlüsseln, Tokens oder vollständigen Raum-IDs.
- Encoder-Defaults: lange Kante 1280 px, 30 fps, 3 Mbit/s, Keyframe alle 4 s und auf Anforderung.

## Review Focus

1. Viewer verbindet sich, während das iPhone schon sendet (Mitte des Streams) → muss Config + Keyframe anfordern und erhalten (Test in Task 6).
2. Relay-Neustart / Netzwechsel am iPhone (WLAN→Mobilfunk) → beide Seiten verbinden neu und handshaken erneut (Task 6: Reconnect-Test).
3. Langsamer Viewer → Relay darf nicht unbegrenzt puffern; Sender drosselt statt Speicher zu sprengen (Task 1: Backpressure-Test).
4. Zweites Gerät/Angreifer mit falschem Schlüssel im Raum → Handshake abgelehnt, legitime Sitzung bleibt bestehen (Task 6).
5. Fremde Webseite im selben Browser greift auf 127.0.0.1:47800 zu (DNS-Rebinding/CSRF) → 403 (Task 7).

---

### Task 1: Relay-Kern
**Files:** `go.mod`, `internal/relay/{hub.go,conn.go,limits.go}`, `internal/relay/hub_test.go`
**Produces:** `relay.Config{AccessToken string; MaxConnsPerIP, MaxRooms int; MaxMessage int64; BytesPerSec int; IdleTimeout time.Duration}`, `relay.NewServer(cfg) http.Handler` (Route `GET /v1/connect?room=<b64url 32B>&role=phone|viewer`, `GET /healthz`).
- [ ] Tests: Weiterleitung phone↔viewer bitgenau; Presence-JSON `{"t":"peer","present":true|false}`; falsches/fehlendes Token → 401; ungültige Raum-ID/Rolle → 400; Nachricht > MaxMessage → Verbindung zu; gleiche Rolle verbindet neu → alte Verbindung ersetzt; IP-Limit → 429; Backpressure: blockierter Viewer hält Sender an statt zu puffern (Queue ≤ 8 Nachrichten).
- [ ] Implementieren, Tests grün (`go test ./internal/relay -race`), committen.

### Task 2: Relay-Programm & Deployment
**Files:** `cmd/relay/main.go`, `deploy/Dockerfile.relay`, `deploy/docker-compose.yml`, `deploy/Caddyfile`
- [ ] Flags/Env (`RELAY_TOKEN`, `-listen`, `-autocert-domain`, `-tls-cert/-tls-key`), Security-Header, Timeouts, Graceful Shutdown; Dockerfile distroless nonroot. `go build`, Smoke-Test `/healthz`.

### Task 3: Protokoll-Paket
**Files:** `internal/proto/{messages.go,chunk.go,pairing.go}`, Tests, `testdata/golden/*.bin|json`
**Produces:** `proto.EncodeVideoConfig/DecodeVideoConfig`, `proto.VideoFrame{Key bool; Orientation uint8; TimestampUS uint64; Data []byte}`, `proto.Chunker(max int)`, `proto.Reassembler(maxTotal int)`, `proto.PairingPayload{V int; Relay, Token, Name string; PCKey, PSK [32]byte}` mit `Encode() string` (`SB1:`+b64url(JSON)) / `ParsePairing(string)`, `proto.PairingRoom(psk) [32]byte` (HKDF-SHA256, info `"ScreenBridge/1 pairing room"`).
- [ ] Tests inkl. Grenzfälle (leere/abgeschnittene/übergroße Nachrichten, unbekannter Typ, fehlendes Final-Flag), Golden-Dateien für Swift erzeugen.

### Task 4: Noise-Sitzungen (Go)
**Files:** `internal/session/{noise.go,pair.go}`, Tests mit `testdata/noise/vectors.json` (Cacophony-Auszug IK/IKpsk2)
**Produces:** `session.Responder` (Sitzung: prüft gepinnten Schlüssel; Kopplung: liefert Initiator-Key zur Bestätigung), `session.Initiator` (für Tests/Simulator), `session.Transport{Encrypt(pt) ([]byte, error); Decrypt(ct) ([]byte, error)}`.
- [ ] Vektor-Tests gegen flynn/noise-Konfiguration; Tests: falscher Schlüssel, falsches psk, falscher Prolog, Replay einer Nachricht, Nonce-Reihenfolge.

### Task 5: Viewer-Zustand
**Files:** `internal/store/{store.go,protect_windows.go,protect_other.go}`, Tests
**Produces:** `store.State{Identity [32]byte priv; Devices []Device; Relay, Token, PCName string}`, `store.Load(path)/Save`.
- [ ] DPAPI auf Windows (Cross-Compile prüfen), 0600 sonst; atomarer Write; Tests für Roundtrip und Rechte.

### Task 6: Viewer-Kern (Relay-Client, Geräte, Kopplung)
**Files:** `internal/viewer/{device.go,pairing.go,manager.go}`, `internal/phonesim/` (Go-Simulator), e2e-Test
- [ ] E2E-Test: echter Relay (httptest) + Simulator koppelt, streamt, Viewer erhält Frames; Mitte-des-Streams-Beitritt fordert Keyframe; Reconnect nach Relay-Abbruch; fremder Schlüssel abgelehnt; abgelaufenes/benutztes psk abgelehnt.

### Task 7: Lokaler Server & Launcher
**Files:** `internal/localui/server.go`, `cmd/viewer/main.go`, `web/embed.go`
- [ ] Tests: Host≠127.0.0.1:port → 403; Origin fremd → 403; ohne Cookie → 401; Einmal-Token nur einmal einlösbar; CSP/Header gesetzt. Browser-Start (Edge `--app`, sonst Standardbrowser), Windows-Cross-Compile.

### Task 8: Browser-UI
**Files:** `web/static/{index.html,app.css,app.js,decoder.js,ui.js}`
- [ ] Playwright-E2E: Simulator streamt echtes H.264 (ffmpeg-generiert) → Canvas zeigt Bild (nicht-schwarze Pixel), Statistik aktualisiert, Kopplungsdialog mit QR.

### Task 9: ScreenBridgeKit (Swift)
**Files:** `ios/ScreenBridgeKit/Package.swift`, `Sources/ScreenBridgeKit/{Noise.swift,Messages.swift,Chunk.swift,Pairing.swift}`, `Tests/...`
- [ ] Tests (Docker `swift:6.0-noble`): Cacophony-Vektoren IK/IKpsk2, Golden-Dateien aus Task 3, Grenzfälle.

### Task 10: Swift-Relay-Client + Interop
**Files:** `Sources/ScreenBridgeKit/{RelayClient.swift,PhoneSession.swift}`, `Sources/sbphonesim/main.swift`
- [ ] Interop: Swift-Simulator (Linux) koppelt mit Go-Viewer über Go-Relay und streamt Testframes.

### Task 11: iOS-App, Extension, CI
**Files:** `ios/project.yml`, `ios/App/*`, `ios/BroadcastExtension/*`, `.github/workflows/{ci.yml,ios.yml}`
- [ ] App: Geräteliste, QR-Scanner (AVFoundation), Kopplung mit Fingerabdruck, Broadcast-Picker. Extension: Drosselung, VTPixelTransfer-Skalierung, VTCompressionSession, Backpressure, Leerlauf-Stopp. CI: Go-Tests, Swift-Tests (Linux), macOS-Build + unsigned IPA.

### Task 12: Doku & Sicherheitsprüfung
**Files:** `README.md`, `docs/{SECURITY.md,PROTOCOL.md,SETUP.md}`
- [ ] Bedrohungsmodell, Protokoll, Anleitung (Relay, Windows, iPhone-Sideload); unabhängiges Sicherheits-Review der Implementierung, Befunde beheben.
