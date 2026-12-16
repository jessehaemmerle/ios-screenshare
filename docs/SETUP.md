# Einrichtung

Du brauchst: einen Server mit öffentlicher Adresse für den Relay, deinen Windows-PC und dein iPhone
(iOS 16 oder neuer).

## 1. Relay-Server

Der Relay sieht nur verschlüsselte Daten. Trotzdem solltest du ihn mit einem Zugangstoken
schützen, damit niemand sonst deine Bandbreite nutzt.

### Variante A: Docker + Caddy (empfohlen)

Voraussetzungen: ein Linux-Server, ein DNS-Eintrag (z. B. `relay.deinedomain.at`) auf seine IP,
offene Ports 80 und 443.

```bash
git clone https://github.com/jessehaemmerle/ios-screenshare.git && cd ios-screenshare
```

```bash
cp deploy/.env.example deploy/.env
```

Token erzeugen und zusammen mit der Domain in `deploy/.env` eintragen:

```bash
docker build -q -f deploy/Dockerfile.relay -t screenbridge-relay . && docker run --rm screenbridge-relay -gen-token
```

```bash
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build
```

Caddy holt automatisch ein TLS-Zertifikat. Prüfen: `https://relay.deinedomain.at/healthz` liefert `ok`.

### Variante B: eine einzelne Datei

```bash
RELAY_TOKEN=<token> ./screenbridge-relay-linux-amd64 -autocert-domain relay.deinedomain.at
```

(lauscht auf 443 und 80; Zertifikate unter `/var/lib/screenbridge-relay/certs`)

## 2. Windows-Viewer

1. `screenbridge-viewer-windows-amd64.exe` (ARM-PCs: `…-arm64.exe`) aus den CI-Artefakten laden
   und die Prüfsumme mit `SHA256SUMS` vergleichen – oder selbst bauen:
   `GOOS=windows go build -o screenbridge-viewer.exe ./cmd/viewer`
2. Irgendwo in deinem Benutzerordner ablegen und doppelklicken. Keine Installation, keine Admin-Rechte.
   SmartScreen warnt bei unsignierten Programmen: *Weitere Informationen → Trotzdem ausführen*.
3. Es öffnet sich ein Konsolenfenster und ein Edge-Fenster. Unter *Einstellungen*:
   - Relay-Server: `wss://relay.deinedomain.at`
   - Zugangstoken: das Token von oben
   - Name dieses PCs
4. Konsolenfenster offen lassen. *Enter* öffnet das Viewer-Fenster erneut.

Daten liegen in `%LOCALAPPDATA%\ScreenBridge\state.bin`, verschlüsselt mit Windows-DPAPI.
Die Oberfläche läuft nur unter `http://127.0.0.1:47800` und ist von anderen Rechnern nicht erreichbar.

## 3. iPhone-App

### Mit einem Mac (empfohlen)

```bash
brew install xcodegen && cd ios && xcodegen generate && open ScreenBridge.xcodeproj
```

In `ios/project.yml` vorher `SB_BUNDLE_ID` auf eine eigene Kennung ändern (z. B.
`at.deinname.screenbridge`). In Xcode bei beiden Targets dein Team auswählen
(eine kostenlose Apple-ID genügt; die App läuft dann 7 Tage und muss danach neu installiert werden),
iPhone anschließen, *Run*.

### Ohne Mac (Sideloading von Windows)

1. Im GitHub-Actions-Lauf das Artefakt `screenbridge-ios-unsigned-ipa` laden.
2. Mit [Sideloadly](https://sideloadly.io) und deiner Apple-ID auf das iPhone installieren.
3. Auf dem iPhone: *Einstellungen → Allgemein → VPN und Geräteverwaltung → deiner Apple-ID vertrauen*
   und ggf. den Entwicklermodus aktivieren.

Hinweis: App und Extension teilen ihre Schlüssel über eine Keychain-Gruppe. Das Sideloading-Werkzeug
muss diese Berechtigung beim Neusignieren übernehmen. Das ist nicht auf einem Gerät getestet. Erscheint
beim Start der Übertragung „ScreenBridge kann seine Schlüssel nicht lesen“, nimm den Weg über einen Mac.

## 4. Koppeln und übertragen

1. PC: **iPhone koppeln** → QR-Code erscheint (5 Minuten gültig, einmalig).
2. iPhone: **+** → Code scannen. Das iPhone zeigt seinen Fingerabdruck.
3. PC: Name und Fingerabdruck erscheinen. **Nur wenn beide Codes übereinstimmen**, auf *koppeln* klicken.
4. iPhone: Übertragungsknopf → *ScreenBridge* → *Übertragung starten*. Alternativ: Kontrollzentrum →
   *Bildschirmaufnahme* lange drücken → *ScreenBridge*.
5. Beenden: rote Anzeige oben am iPhone antippen → *Stoppen*.

Entkoppeln: am PC *Entfernen*, am iPhone nach links wischen → *Entkoppeln*.

## Ohne iPhone ausprobieren

```bash
ffmpeg -f lavfi -i testsrc2=size=390x844:rate=30 -t 10 -c:v libx264 -bf 0 -g 60 -x264-params slices=1 -pix_fmt yuv420p test.h264
```

```bash
go run ./cmd/phonesim -pair 'SB1:…' -h264 test.h264
```

Den `SB1:`-Text erhältst du, indem du den QR-Code mit einem beliebigen QR-Leser ausliest.
