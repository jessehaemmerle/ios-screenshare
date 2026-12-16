# Sicherheit und Bedrohungsmodell

Dieses Dokument beschreibt, was ScreenBridge schützt, gegen wen, mit welchen Kontrollen – und
welche Risiken bewusst bleiben. Stand: 2026-12-16.

## 1. Werte (nach Wichtigkeit)

1. **Bildschirminhalt live** – Passwörter, Nachrichten, Banking: alles, was auf dem iPhone sichtbar ist.
2. **Private Schlüssel und Kopplungen** – wer sie hat, kann künftig mitschauen (PC-Schlüssel) oder
   sich als iPhone ausgeben (iPhone-Schlüssel).
3. **Windows-Benutzerkonto** – der Viewer darf keine neue Angriffsfläche öffnen.
4. **Verfügbarkeit und Kosten des Relays.**

## 2. Akteure

| Akteur | Fähigkeit |
|---|---|
| Netzwerkangreifer (WLAN, ISP, Mobilfunk) | liest/verändert/verzögert Verkehr |
| Relay-Betreiber oder kompromittierter Relay | sieht alle Verbindungen, kann Nachrichten verwerfen, wiederholen, umleiten, eigene einschleusen |
| Fremde im Internet | finden den Relay und verbinden sich |
| Bösartige Webseite im Browser des PC-Nutzers | kann Anfragen an `127.0.0.1` schicken, DNS-Rebinding versuchen |
| Andere Benutzer desselben Windows-PCs | erreichen `127.0.0.1`-Ports |
| Jemand, der den Kopplungs-QR-Code fotografiert | kennt Relay, Token, PC-Public-Key und Einmal-Geheimnis |
| Diebstahl/Verlust eines Geräts | physischer Zugriff |
| Kompromittierte Abhängigkeit | Code in Build oder Laufzeit |

## 3. Datenfluss und Vertrauensgrenzen

```mermaid
flowchart LR
  subgraph iPhone
    RK[ReplayKit] --> EXT[Broadcast-Extension<br/>H.264 + Noise]
    APP[App: Kopplung, QR-Scan] --> KC[(Keychain<br/>WhenUnlockedThisDeviceOnly)]
    EXT --> KC
  end
  subgraph Internet
    RELAY[Relay-Server<br/>blind]
  end
  subgraph WindowsPC[Windows-PC]
    VIEW[screenbridge-viewer.exe<br/>Noise, DPAPI] --> ST[(state.bin<br/>DPAPI)]
    VIEW -- "ws://127.0.0.1 (Einmal-Token→Sitzungsgeheimnis, Host/Origin)" --> UI[Edge: WebCodecs-UI]
  end
  EXT -- "WSS/TLS 1.3 · B1" --> RELAY
  RELAY -- "WSS/TLS 1.3 · B2" --> VIEW
  APP -. "QR-Code (optisch) · B3" .- UI
```

| Grenze | Durchsetzung |
|---|---|
| B1/B2 Endgerät ↔ Relay | TLS 1.3 (Transport), darin **Noise E2E** – der Relay ist außerhalb der Vertrauensgrenze |
| B3 Kopplung | optischer Kanal (QR) überträgt PC-Public-Key + Einmal-Geheimnis; Fingerabdruck-Vergleich |
| PC-Prozess ↔ Browser | nur `127.0.0.1`, exakte Host-/Origin-Prüfung, Einmal-Token → Sitzungsgeheimnis (kein Cookie), CSP |
| App ↔ Extension | gemeinsame Keychain-Zugriffsgruppe derselben App |

## 4. Kontrollen

### Kryptographie
- **Kopplung:** `Noise_IKpsk1_25519_AESGCM_SHA256`. Der QR-Code liefert dem iPhone den
  statischen PC-Schlüssel (kein MITM möglich, auch nicht durch den Relay). Das Einmal-Geheimnis
  (`psk`, 256 Bit) wird mit der **ersten** Nachricht geprüft (`psk1`), deshalb fragt der PC nur
  nach Bestätigung, wenn das Gegenüber den echten Code kennt (`internal/viewer/pairing.go`).
  Der Code gilt 5 Minuten und nur einmal; der Nutzer vergleicht zusätzlich einen 60-Bit-Fingerabdruck
  des iPhone-Schlüssels auf beiden Bildschirmen und bestätigt am PC.
- **Sitzung:** `Noise_IK_25519_AESGCM_SHA256` mit beiden statischen Schlüsseln gepinnt; frische
  Ephemeral-Schlüssel je Sitzung (**Forward Secrecy**). Der Viewer vergleicht den Initiator-Schlüssel
  zeitkonstant mit dem gekoppelten (`internal/viewer/device.go`).
- **Bindung:** Der Noise-Prolog enthält Protokollversion, Modus und Raum-ID – Nachrichten aus anderem
  Kontext scheitern.
- **Transport:** AES-256-GCM mit Zähler-Nonces; Wiederholen, Umordnen oder Verändern einer Nachricht
  bricht die Sitzung ab und erzwingt einen neuen Handshake.
- **Prüfung:** Go-Wrapper und eigene Swift-Implementierung bestehen die offiziellen Cacophony-Testvektoren;
  Go↔Swift-Interop-Test inkl. Fingerabdruck-Gleichheit; alle Parser gegen gemeinsame Golden-Dateien.

### Relay
- Räume mit 256-Bit-IDs; Sitzungsräume werden zufällig erzeugt und nur verschlüsselt übertragen
  (wer den QR-Code kennt, kennt den Sitzungsraum nicht).
- Optionales Zugangstoken (`Authorization: Bearer`, ≥ 32 Zeichen, zeitkonstanter Vergleich).
- Limits: Nachrichtengröße 66 000 B, 64 Räume, 16 Verbindungen und 60 Verbindungsaufbauten pro
  Minute je IPv4-Adresse bzw. IPv6-/64, Rate pro Verbindung, Keepalive; Gegendruck statt
  unbegrenzter Puffer. Der schlimmste Pufferbedarf (~50 MiB) liegt nachweislich unter dem
  Container-Limit (Test `TestDefaultLimitsFitMemoryBudget`). Browser-Origins werden abgelehnt.
- Klartext-HTTP nur auf Loopback oder hinter TLS-Proxy; TLS 1.3 (Relay und Caddy erzwingen es); keine Inhalte, Tokens oder
  vollständigen Raum-IDs in Logs (Caddy-Logs ohne URI/Header).
- Container: distroless, nonroot, read-only, keine Capabilities.

### Windows-Viewer
- Lauscht ausschließlich auf `127.0.0.1` → keine Firewall-Freigabe, keine Admin-Rechte.
- **DNS-Rebinding:** nur exakt `Host: 127.0.0.1:<port>` wird bedient.
- **CSRF / Cross-Site-WebSocket-Hijacking:** exakte `Origin`-Prüfung für Login und WebSocket.
- **Andere lokale Benutzer:** Zugriff nur mit einem Sitzungsgeheimnis, das ausschließlich gegen ein
  Einmal-Token (256 Bit, 10 min) aus dem Startprozess eingetauscht wird. Das Token steht nur im
  URL-Fragment und wird sofort entfernt. Das Geheimnis liegt im `sessionStorage` (pro Origin
  **inklusive Port** getrennt) und wird als erste WebSocket-Nachricht geprüft; es läuft nach 24 h ab.
  Bewusst **keine Cookies**: Cookies gelten für alle Ports von `127.0.0.1`, eine Seite auf einem
  anderen lokalen Port hätte sie erhalten (Befund aus dem Sicherheits-Review, behoben).
- **CSP** `default-src 'self'`, keine Inline-Skripte, `frame-ancestors 'none'`; Gerätenamen nur per
  `textContent`.
- Browser darf dem iPhone nur `keyframe` und `quality` (mit Grenzen) senden.
- Schlüssel und Kopplungen per **DPAPI** an das Windows-Konto gebunden; atomare Schreibvorgänge.

### iPhone
- Übertragung startet nur durch den Nutzer (ReplayKit-Picker), rote Statusanzeige während der Übertragung.
- Schlüssel im Schlüsselbund, `WhenUnlockedThisDeviceOnly` (kein Backup, keine Migration).
- QR-Scan in der App statt URL-Schema (keine Übernahme durch fremde Apps).
- Kodierung nur, solange ein authentifizierter Viewer verbunden ist; Ende nach 10 min ohne Viewer.
- Strikte Prüfung aller Kopplungsdaten (nur `wss://`, keine Zugangsdaten in URLs, Namenslängen).
- Gerätenamen ohne Steuer- und Formatzeichen (keine Bidi-Tricks im Bestätigungsdialog).
- **Schlüsselbestätigung:** Der PC meldet „Überträgt“ erst nach dem ersten authentifizierten Record
  des iPhones; eine verfälschte Handshake-Antwort blockiert das iPhone nicht, ausbleibende Antworten
  führen zu einem neuen Handshake.

## 5. Top-Risiken

| # | Bedrohung (STRIDE) | Risiko | Kontrolle | Restrisiko |
|---|---|---|---|---|
| 1 | Relay/Netz liest Bildschirm (I) | kritisch → niedrig | Noise E2E mit gepinnten Schlüsseln | Metadaten (wer, wann, wie viel) bleiben sichtbar |
| 2 | MITM bei Kopplung durch Relay (S/T) | hoch → niedrig | PC-Key im QR, psk1, Fingerabdruck | Nutzer bestätigt ungeprüft *und* Angreifer hat QR in < 5 min |
| 3 | Fremde Webseite steuert lokalen Viewer (E/I) | hoch → niedrig | Host/Origin-Prüfung, Cookie aus Einmal-Token, CSP | Schadsoftware unter demselben Windows-Konto (außerhalb des Modells) |
| 4 | Gestohlene Schlüssel (S/I) | mittel | Keychain ThisDeviceOnly, DPAPI | entsperrtes Gerät in fremden Händen; Entkoppeln auf beiden Seiten |
| 5 | Relay-Missbrauch/DoS (D) | mittel | Token, Limits, Gegendruck | Relay-Betreiber kann den Dienst jederzeit verweigern |

## 6. Bewusst akzeptierte Risiken

- **Metadaten** am Relay (IP-Adressen, Zeiten, Datenmengen) – inhärent bei einem Relay.
- **Verfügbarkeit** hängt am Relay; wer ihn kontrolliert, kann trennen (nicht mitlesen).
- **Lokale Schadsoftware** unter demselben Benutzerkonto (PC) bzw. ein Jailbreak (iPhone) kann
  alles, was auch der Nutzer kann – nicht abwehrbar und außerhalb des Modells.
- **Bildschirminhalt auf dem PC:** Was angezeigt wird, kann dort abfotografiert/aufgenommen werden.
  ReplayKit überträgt auch sensible Inhalte (iOS blendet manche Eingaben aus, verlassen sollte man sich
  darauf nicht). Übertragung beenden, bevor man Passwörter eingibt.
- **Replay einer alten Handshake-Nachricht** durch den Relay führt höchstens zu einem neuen,
  nicht abschließbaren Handshake (kurzer Verbindungsabbruch, kein Zugriff).
- **Relay-Token im QR-Code:** Das Zugangstoken schützt nur die Bandbreite, nicht den Inhalt, und
  steht in jedem Kopplungscode. Wer einen QR-Code gesehen hat, kann den Relay weiter nutzen (aber
  nichts mitlesen). Nach einem Leck: neues Token setzen und die iPhones neu koppeln.
- **Unsignierte Windows-`.exe`:** SmartScreen warnt; selbst bauen oder Prüfsummen (`SHA256SUMS`) vergleichen.

## 7. Annahmen

- Der Nutzer vergleicht den Fingerabdruck bei der Kopplung oder zeigt den QR-Code niemandem.
- Microsoft Edge/Chrome (WebCodecs) ist aktuell; der Browser trennt Origins korrekt.
- iOS-Keychain und Windows-DPAPI erfüllen ihre dokumentierten Garantien.
- Das Relay-Zertifikat stammt von einer öffentlichen CA (Let's Encrypt über Caddy/Autocert).

## 8. Schwachstellen melden

Bitte nicht öffentlich als Issue, sondern direkt an den Repository-Besitzer.
