# ScreenBridge – Design (2026-12-16)

## Absicht

Der Nutzer will den Bildschirm seines iPhones auf seinem Windows-PC sehen – über das
Internet, auch wenn beide Geräte in verschiedenen Netzen (NAT, Mobilfunk, Firmen-WLAN)
sind. Auf Windows darf nichts Admin-Rechte brauchen. Sicherheit hat Vorrang vor Komfort.
Fernsteuerung ist Bonus.

## Ziele

- Live-Bildschirmübertragung iPhone → Windows, typ. < 300 ms Glas-zu-Glas bei nahem Relay.
- Funktioniert hinter beliebigem NAT/Firewall, solange ausgehendes HTTPS (TCP 443) erlaubt ist.
- Windows: portable `.exe`, keine Installation, keine Admin-Rechte, keine Firewall-Freigabe.
- Ende-zu-Ende-Verschlüsselung: Der Relay-Server ist **nicht vertrauenswürdig** und sieht nur Chiffretext.
- Gegenseitige Authentisierung mit fest gekoppelten (gepinnten) Schlüsseln; Kopplung per QR-Code.
- Bonus (günstig): Screenshot, Aufnahme (WebM), Vollbild, Statistik (fps, Bitrate, RTT),
  Qualitätsregelung vom PC aus, Rotation.

## Nicht-Ziele

- **Fernsteuerung des iPhones.** iOS bietet Drittanbieter-Apps keine API, um Eingaben
  systemweit einzuspeisen. Nur dokumentiert (Ausbauidee: BLE-HID-Brücke mit ESP32 +
  AssistiveTouch).
- Ton-Übertragung (späterer Ausbau; ReplayKit liefert App-Audio).
- Mehrere gleichzeitige Zuschauer, Gruppen, Konten, Cloud-Dienst.

## Anti-Ziele (wäre ein Fehlschlag, selbst wenn es „funktioniert“)

- Der Server-Betreiber oder ein Angreifer im Netz kann das Bild sehen.
- Jemand kann ohne Zutun am iPhone mitschauen.
- Windows-Teil öffnet einen von außen erreichbaren Port oder braucht Admin-Rechte.
- Fremd-Webseiten im Browser können den lokalen Viewer ansprechen (DNS-Rebinding, CSRF).

## Randbedingungen

- iOS: systemweite Bildschirmaufnahme nur über ReplayKit **Broadcast Upload Extension**;
  Start nur durch den Nutzer; Speicherlimit der Extension ca. 50 MB; Hauptapp wird im
  Hintergrund suspendiert → Netzwerk + Kodierung laufen **in der Extension**.
- iOS-Build braucht Xcode/macOS → GitHub Actions (macOS-Runner) baut unsigned IPA;
  Installation z. B. mit Sideloadly (Windows) + Apple-ID.
- Rendezvous über das Internet braucht einen öffentlich erreichbaren Server.

## Ansätze

1. **WebRTC (P2P + STUN/TURN), Viewer im Browser.** Geringste Latenz, P2P spart
   Bandbreite. Aber: WebRTC-Framework in der 50-MB-Extension ist schwer und nicht im
   Container testbar; Signalisierungsserver kann ohne Out-of-band-Prüfung DTLS-MITM
   machen; TURN braucht UDP-Freigaben beim Hosting.
2. **Eigenes Relay + Noise-E2E + H.264 (VideoToolbox) + WebCodecs (gewählt).** Ein
   kleines Go-Relay leitet verschlüsselte Nachrichten über WSS/443 weiter. Leichtgewichtig
   in der Extension (nur Apple-Frameworks), volle Kontrolle über Kryptographie, mit
   offiziellen Noise-Testvektoren prüfbar, geht durch fast jede Firewall. Nachteil: aller
   Verkehr läuft über das Relay (Bandbreite, ein paar ms Latenz).
3. **Fertige Fernwartung (TeamViewer/AnyDesk/Chrome Remote Desktop).** Kein eigener Code,
   aber Drittanbieter-Cloud sieht Metadaten, nicht selbst hostbar; entspricht nicht dem
   Wunsch „erstelle eine App“.

Gewählt: **2**, vom Nutzer am 2026-12-16 freigegeben.

## Architektur

```
iPhone                                    Internet                      Windows-PC (ohne Admin)
┌────────────────────────────┐         ┌──────────────┐        ┌────────────────────────────────┐
│ App (SwiftUI): Kopplung,   │         │ Relay (Go)   │        │ screenbridge-viewer.exe (Go)   │
│ QR-Scan, Geräte, Start     │         │ WSS :443     │        │  - Identität (DPAPI)           │
│ Broadcast-Extension:       │  WSS    │ blind: leitet│  WSS   │  - Noise-Responder             │
│  ReplayKit → Skalieren →   ├────────►│ Chiffretext  │◄───────┤  - Relay-Client                │
│  VideoToolbox H.264 →      │         │ weiter       │        │  - Loopback-HTTP 127.0.0.1     │
│  Noise-Transport           │         └──────────────┘        │        │ ws (Token+Cookie)     │
└────────────────────────────┘                                 │  Edge/Chrome: WebCodecs → Canvas│
                                                               └────────────────────────────────┘
```

### Komponenten

- `relay/` → `cmd/relay`: Go, eine Binärdatei/Docker. Räume (256-Bit-ID) mit je genau
  einer Rolle `phone` und `viewer`. Leitet Binärnachrichten ≤ 66 000 Byte unverändert weiter,
  meldet Anwesenheit des Gegenübers als Text-JSON. Optionales Zugangstoken
  (`Authorization: Bearer`), Limits (Verbindungen/IP, Räume, Rate, Nachrichtengröße,
  Leerlauf-Timeouts), TLS via Autocert oder Reverse-Proxy, keine Inhalts-Logs.
- `cmd/viewer` + `internal/viewer`: Go. Hält PC-Identität (X25519) und Kopplungen in einer
  per DPAPI (Windows) bzw. 0600-Datei (andere OS) geschützten Zustandsdatei. Verbindet sich
  je gekoppeltem Gerät mit dessen Raum, führt Noise aus, entschlüsselt, reicht Video an den
  Browser über Loopback-WebSocket weiter. Erzeugt QR-Codes (PNG) für die Kopplung.
- `web/`: Browser-UI ohne Fremdbibliotheken (WebCodecs `VideoDecoder`, Canvas, MediaRecorder).
- `ios/`: XcodeGen-Projekt mit App, Broadcast-Extension und lokalem Swift-Paket
  `ScreenBridgeKit` (Noise, Framing, Kopplungsdaten, Keychain, Relay-Client) – nur
  Apple-Frameworks; unter Linux wird für Tests `swift-crypto` verwendet.

### Protokoll (Kurzfassung, Details in `docs/PROTOCOL.md`)

- Kopplung: Viewer erzeugt Einmal-Geheimnis `psk` (32 B) und QR mit Relay-URL, Token,
  PC-Public-Key, `psk`, PC-Name; gültig 5 min, einmalig. Kopplungsraum = HKDF(psk).
  iPhone ist Initiator von `Noise_IKpsk2_25519_AESGCM_SHA256`. Viewer zeigt Name +
  Fingerabdruck des iPhone-Schlüssels und verlangt Bestätigung; Antwort enthält zufällige
  Sitzungs-Raum-ID (verschlüsselt).
- Sitzung: iPhone-Extension ist Initiator von `Noise_IK_25519_AESGCM_SHA256`; Viewer
  akzeptiert nur den gepinnten Schlüssel des Raums. Prolog bindet Version, Modus, Raum-ID.
- Transport: Noise-Nachrichten ≤ 65 535 B; größere Nutzlasten (Keyframes) in Stücke
  geteilt, Reassemblierung mit Obergrenze 8 MB. Innere Typen: VideoConfig (avcC),
  VideoFrame (Keyframe-Flag, Orientierung, Zeitstempel, AVCC-NALUs), Control (JSON:
  keyframe, quality, ping/pong, info).

## Bedrohungsmodell (Kurzfassung, ausführlich in `docs/SECURITY.md`)

Werte (Rangfolge): 1. Bildschirminhalt live; 2. private Schlüssel/Kopplungen;
3. Windows-Benutzerkonto (keine neue Angriffsfläche); 4. Verfügbarkeit/Kosten des Relays.

Wichtigste Kontrollen: E2E-Noise mit gepinnten Schlüsseln (Relay blind); QR als
Out-of-band-Kanal gegen MITM; Einmal-`psk` mit Ablauf + Bestätigung + Fingerabdruck;
Loopback-Server nur 127.0.0.1, Host- und Origin-Prüfung, Einmal-Token → HttpOnly-
SameSite-Strict-Cookie, strikte CSP; Schlüssel in Keychain (`WhenUnlockedThisDeviceOnly`)
bzw. DPAPI; Relay-Limits gegen Missbrauch; ReplayKit erzwingt Start durch Nutzer und
rote Statusanzeige; Extension beendet sich nach Leerlauf ohne Viewer.

## Was dem Builder überlassen ist

Konkrete Limits/Defaults, UI-Gestaltung, Encoder-Parameter (Start: lange Kante 1280 px,
30 fps, 3 Mbit/s, Keyframe alle 4 s + auf Anforderung), Bibliothekswahl im Go-Teil (vetten).
