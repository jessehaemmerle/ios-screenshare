package proto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	protocolTag    = "ScreenBridge/1"
	pairingPrefix  = "SB1:"
	maxPairingText = 1024
	maxNameLen     = 64
	maxTokenLen    = 256
)

// Prologue binds protocol version, mode and room into the Noise handshake.
func Prologue(mode byte, room [32]byte) []byte {
	p := make([]byte, 0, len(protocolTag)+1+32)
	p = append(p, protocolTag...)
	p = append(p, mode)
	return append(p, room[:]...)
}

// PairingRoom derives the rendezvous room for a pairing secret.
func PairingRoom(psk [32]byte) [32]byte {
	k, err := hkdf.Key(sha256.New, psk[:], nil, protocolTag+" pairing room", 32)
	if err != nil {
		panic(err) // only fails for invalid lengths
	}
	var r [32]byte
	copy(r[:], k)
	return r
}

// EncodeRoom renders a room ID for the relay URL.
func EncodeRoom(r [32]byte) string { return base64.RawURLEncoding.EncodeToString(r[:]) }

// DecodeRoom parses a room ID.
func DecodeRoom(s string) ([32]byte, error) {
	var r [32]byte
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return r, errors.New("proto: bad room id")
	}
	copy(r[:], b)
	return r, nil
}

// PairingPayload is what the viewer shows as QR code.
type PairingPayload struct {
	Relay string
	Token string
	Name  string
	PCKey [32]byte // viewer's static X25519 public key
	PSK   [32]byte // one-time pairing secret
}

type pairingJSON struct {
	V int    `json:"v"`
	R string `json:"r"`
	T string `json:"t,omitempty"`
	N string `json:"n"`
	K string `json:"k"`
	P string `json:"p"`
}

// Encode validates and renders the payload as "SB1:" + base64url(JSON).
func (p PairingPayload) Encode() (string, error) {
	if err := p.validate(); err != nil {
		return "", err
	}
	return p.encodeUnchecked()
}

func (p PairingPayload) encodeUnchecked() (string, error) {
	j, err := json.Marshal(pairingJSON{
		V: 1, R: p.Relay, T: p.Token, N: p.Name,
		K: base64.RawURLEncoding.EncodeToString(p.PCKey[:]),
		P: base64.RawURLEncoding.EncodeToString(p.PSK[:]),
	})
	if err != nil {
		return "", err
	}
	return pairingPrefix + base64.RawURLEncoding.EncodeToString(j), nil
}

// ParsePairing decodes and strictly validates a scanned QR payload.
func ParsePairing(s string) (PairingPayload, error) {
	var p PairingPayload
	if len(s) > maxPairingText {
		return p, errors.New("pairing: payload too long")
	}
	rest, ok := strings.CutPrefix(s, pairingPrefix)
	if !ok {
		return p, errors.New("pairing: not a ScreenBridge code")
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return p, errors.New("pairing: bad encoding")
	}
	var j pairingJSON
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return p, errors.New("pairing: bad JSON")
	}
	if j.V != 1 {
		return p, fmt.Errorf("pairing: unsupported version %d", j.V)
	}
	k, err1 := base64.RawURLEncoding.DecodeString(j.K)
	ps, err2 := base64.RawURLEncoding.DecodeString(j.P)
	if err1 != nil || err2 != nil || len(k) != 32 || len(ps) != 32 {
		return p, errors.New("pairing: bad key")
	}
	p.Relay, p.Token, p.Name = j.R, j.T, j.N
	copy(p.PCKey[:], k)
	copy(p.PSK[:], ps)
	return p, p.validate()
}

func (p PairingPayload) validate() error {
	if err := ValidateRelayURL(p.Relay); err != nil {
		return err
	}
	if len(p.Token) > maxTokenLen || !printableASCII(p.Token) {
		return errors.New("pairing: bad token")
	}
	if err := ValidateName(p.Name); err != nil {
		return err
	}
	if p.PCKey == [32]byte{} || p.PSK == [32]byte{} {
		return errors.New("pairing: zero key")
	}
	return nil
}

// ValidateRelayURL accepts wss:// URLs, and ws:// only to loopback hosts.
func ValidateRelayURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("relay URL: invalid")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("relay URL: must not contain credentials, query or fragment")
	}
	switch u.Scheme {
	case "wss":
		return nil
	case "ws":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("relay URL: plain ws:// is only allowed to localhost")
	}
	return errors.New("relay URL: scheme must be wss")
}

// ValidateName checks a human-readable device name.
func ValidateName(n string) error {
	if n == "" || len(n) > maxNameLen {
		return errors.New("name: must be 1-64 bytes")
	}
	for _, r := range n {
		if disallowedInName(r) {
			return errors.New("name: control or format characters not allowed")
		}
	}
	return nil
}

// disallowedInName rejects control (Cc) and format (Cf: bidi overrides,
// zero-width characters) code points, which could disguise a name.
func disallowedInName(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar
}

// SanitizeName turns an untrusted display name into a valid one: drops
// control/format characters, trims spaces, truncates to 64 bytes on a rune
// boundary, and falls back to fallback if nothing is left.
func SanitizeName(n, fallback string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(n, "") {
		if !disallowedInName(r) {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	for len(out) > maxNameLen {
		_, size := utf8.DecodeLastRuneInString(out)
		out = out[:len(out)-size]
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return fallback
	}
	return out
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// DeviceID is a short, non-secret local identifier for a paired device,
// derived from (but not revealing) its session room.
func DeviceID(room [32]byte) string {
	h := sha256.Sum256(append([]byte(protocolTag+" device id"), room[:]...))
	return hex.EncodeToString(h[:6])
}

// PairingRequest is the phone's encrypted payload in pairing message 1.
type PairingRequest struct {
	Name string `json:"name"`
}

// PairingAccept is the viewer's encrypted payload in pairing message 2.
type PairingAccept struct {
	Room string `json:"room"`
	Name string `json:"name"`
}
