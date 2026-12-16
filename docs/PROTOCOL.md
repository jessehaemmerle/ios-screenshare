# ScreenBridge-Protokoll, Version 1

Referenzimplementierungen: Go `internal/proto`, `internal/session`; Swift `ios/ScreenBridgeKit`;
Browser `web/static/proto.js`. Gemeinsame Testdaten: `testdata/golden/`, `testdata/noise/vectors.json`.
Alle Zahlen sind Big-Endian.

## Relay

`GET /v1/connect?room=<base64url(32 B)>&role=phone|viewer` als WebSocket über TLS.
Optional `Authorization: Bearer <token>`. Anfragen mit `Origin`-Header werden abgelehnt.

Pro Raum höchstens ein `phone` und ein `viewer`; eine neue Verbindung derselben Rolle ersetzt die alte.
Der Relay schickt Anwesenheitshinweise als Text: `{"t":"peer","present":true|false}` (unauthentisiert –
nur Hinweise). Binärnachrichten (≤ 66 000 B) werden unverändert an das Gegenüber weitergereicht.

## Umschlag (jede Binärnachricht)

| Byte 0 | Bedeutung | Rest |
|---|---|---|
| `0x01` | Sitzung, Handshake 1 (iPhone → PC) | Noise-Nachricht |
| `0x02` | Sitzung, Handshake 2 (PC → iPhone) | Noise-Nachricht |
| `0x11` | Kopplung, Handshake 1 | Noise-Nachricht |
| `0x12` | Kopplung, Handshake 2 | Noise-Nachricht |
| `0x20` | Transport | Noise-Transportnachricht (≤ 65 535 B) |

## Noise

- Kopplung: `Noise_IKpsk1_25519_AESGCM_SHA256`, psk = 32-Byte-Geheimnis aus dem QR-Code.
- Sitzung: `Noise_IK_25519_AESGCM_SHA256`.
- Initiator ist immer das iPhone; Responder der PC (statischer PC-Schlüssel ist dem iPhone bekannt).
- Prolog: `"ScreenBridge/1"` ‖ Modus (`0x01` Sitzung, `0x02` Kopplung) ‖ Raum-ID (32 B).
- Sitzungs-Handshakes haben leere Nutzlasten. Ablauf: iPhone sendet Handshake 1, sobald der Relay
  `present:true` meldet; der PC prüft den statischen iPhone-Schlüssel gegen die Kopplung und antwortet.

### Kopplung

1. PC erzeugt `psk` und zeigt QR: `SB1:` + base64url(JSON)
   `{"v":1,"r":"wss://…","t":"<token>","n":"<PC-Name>","k":"<b64url PC-Pubkey>","p":"<b64url psk>"}`.
2. Kopplungsraum = HKDF-SHA256(ikm=psk, salt=leer, info=`"ScreenBridge/1 pairing room"`, 32 B).
3. iPhone → Handshake 1 mit Nutzlast `{"name":"<iPhone-Name>"}`.
4. PC prüft psk (scheitert sonst sofort), zeigt Name + Fingerabdruck, wartet auf Bestätigung.
5. PC → Handshake 2 mit Nutzlast `{"room":"<b64url neue Sitzungs-Raum-ID>","name":"<PC-Name>"}`.

Fingerabdruck: die ersten 60 Bit von SHA-256(Public Key) in Crockford-Base32, `XXXX-XXXX-XXXX`.

## Transport

Jede Transport-Klartextnachricht: `Flags (1 B)` ‖ Stück eines Records. Flag `0x01` = letztes Stück.
Höchstens 65 518 B Record-Daten pro Stück. Records ≤ 8 MiB.

| Record | Aufbau |
|---|---|
| `0x01` VideoConfig | Codec (1 = H.264) ‖ Breite u16 ‖ Höhe u16 ‖ avcC |
| `0x02` VideoFrame | Flags (Bit 0 = Keyframe) ‖ Orientierung (CGImagePropertyOrientation 1–8) ‖ Zeitstempel µs u64 ‖ AVCC-NALUs (4-Byte-Längen) |
| `0x03` Control | JSON, ≤ 16 KiB |

Control-Nachrichten: PC → iPhone `keyframe`, `quality` (`maxDim` 240–2560, `fps` 1–60,
`kbps` 100–20 000), `ping` (`id`); iPhone → PC `pong` (`id`), `info` (`model`, `os`), `bye` (`reason`).

Nach jedem Sitzungsaufbau sendet das iPhone `info`, `VideoConfig` und einen Keyframe.
