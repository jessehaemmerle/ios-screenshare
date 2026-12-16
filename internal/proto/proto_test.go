package proto

import (
	"bytes"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

const goldenDir = "../../testdata/golden"

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join(goldenDir, name)
	if *update {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read golden %s: %v (run go test -update)", name, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden file", name)
	}
}

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

func TestVideoConfigRoundTrip(t *testing.T) {
	in := VideoConfig{Codec: CodecH264, Width: 1280, Height: 2770, AVCC: []byte{1, 0x64, 0, 0x1f, 0xff, 0xe1, 0, 4, 0x67, 0x64, 0, 0x1f}}
	b := in.Marshal()
	golden(t, "videoconfig.bin", b)
	out, err := ParseVideoConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if out.Codec != in.Codec || out.Width != in.Width || out.Height != in.Height || !bytes.Equal(out.AVCC, in.AVCC) {
		t.Fatalf("got %+v", out)
	}
}

func TestVideoFrameRoundTrip(t *testing.T) {
	in := VideoFrame{Key: true, Orientation: 6, TimestampUS: 1234567890123, Data: seq(300)}
	b := in.Marshal()
	golden(t, "videoframe.bin", b)
	out, err := ParseVideoFrame(b)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Key || out.Orientation != 6 || out.TimestampUS != in.TimestampUS || !bytes.Equal(out.Data, in.Data) {
		t.Fatalf("got %+v", out)
	}
}

func TestParseRejectsMalformedRecords(t *testing.T) {
	cases := map[string][]byte{
		"empty":            {},
		"wrong type":       {byte(RecVideoFrame), 1, 1, 0, 0, 0, 0},
		"config too short": {byte(RecVideoConfig), 1, 0, 1},
		"config codec 0":   {byte(RecVideoConfig), 0, 0, 1, 0, 1, 1},
		"config zero size": {byte(RecVideoConfig), 1, 0, 0, 0, 1, 1},
		"config no avcc":   {byte(RecVideoConfig), 1, 0, 1, 0, 1},
	}
	for name, b := range cases {
		if _, err := ParseVideoConfig(b); err == nil {
			t.Errorf("config %s: expected error", name)
		}
	}
	frames := map[string][]byte{
		"empty":            {},
		"wrong type":       {byte(RecVideoConfig), 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 9},
		"truncated header": {byte(RecVideoFrame), 0, 1, 0, 0},
		"no data":          {byte(RecVideoFrame), 0, 1, 0, 0, 0, 0, 0, 0, 0, 0},
		"bad orientation":  {byte(RecVideoFrame), 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		"reserved flags":   {byte(RecVideoFrame), 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	}
	for name, b := range frames {
		if _, err := ParseVideoFrame(b); err == nil {
			t.Errorf("frame %s: expected error", name)
		}
	}
}

func TestControlRoundTripAndLimits(t *testing.T) {
	b, err := MarshalControl(Control{T: "quality", MaxDim: 1280, FPS: 30, Kbps: 3000})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "control_quality.bin", b)
	c, err := ParseControl(b)
	if err != nil || c.T != "quality" || c.MaxDim != 1280 || c.FPS != 30 || c.Kbps != 3000 {
		t.Fatalf("got %+v, %v", c, err)
	}
	big := append([]byte{byte(RecControl)}, []byte(`{"t":"x","name":"`+strings.Repeat("a", MaxControl)+`"}`)...)
	if _, err := ParseControl(big); err == nil {
		t.Fatal("oversized control must be rejected")
	}
	if _, err := ParseControl([]byte{byte(RecControl), '{'}); err == nil {
		t.Fatal("invalid JSON must be rejected")
	}
	if _, err := ParseControl([]byte{byte(RecControl), '{', '}'}); err == nil {
		t.Fatal("missing type must be rejected")
	}
}

func TestSplitAndReassemble(t *testing.T) {
	rec := seq(150000)
	chunks := SplitRecord(rec)
	if len(chunks) != 3 {
		t.Fatalf("want 3 chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if len(c) > MaxChunkPlaintext {
			t.Fatalf("chunk %d too big: %d", i, len(c))
		}
		final := i == len(chunks)-1
		if (c[0] == ChunkFinal) != final {
			t.Fatalf("chunk %d final flag wrong", i)
		}
	}
	var all []byte
	for _, c := range chunks {
		all = append(all, c...)
	}
	golden(t, "chunks_150000.bin", all) // concatenation of chunk plaintexts

	r := NewReassembler(MaxRecord)
	for i, c := range chunks {
		got, done, err := r.Add(c)
		if err != nil {
			t.Fatal(err)
		}
		if done != (i == len(chunks)-1) {
			t.Fatalf("chunk %d: done=%v", i, done)
		}
		if done && !bytes.Equal(got, rec) {
			t.Fatal("reassembled record differs")
		}
	}
	// The reassembler is reusable after a record completes.
	got, done, err := r.Add(SplitRecord([]byte{9, 9})[0])
	if err != nil || !done || !bytes.Equal(got, []byte{9, 9}) {
		t.Fatalf("second record: %v %v %v", got, done, err)
	}
}

func TestSmallRecordIsOneChunk(t *testing.T) {
	c := SplitRecord([]byte{1, 2, 3})
	if len(c) != 1 || !bytes.Equal(c[0], []byte{ChunkFinal, 1, 2, 3}) {
		t.Fatalf("got %v", c)
	}
}

func TestReassemblerRejectsAbuse(t *testing.T) {
	r := NewReassembler(100000)
	part := append([]byte{0}, make([]byte, MaxChunkPayload)...)
	if _, _, err := r.Add(part); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Add(part); err == nil {
		t.Fatal("exceeding the record limit must fail")
	}
	r = NewReassembler(MaxRecord)
	if _, _, err := r.Add([]byte{}); err == nil {
		t.Fatal("empty chunk must fail")
	}
	if _, _, err := r.Add([]byte{0x02, 1}); err == nil {
		t.Fatal("reserved flag bits must fail")
	}
	if _, _, err := r.Add([]byte{ChunkFinal}); err == nil {
		t.Fatal("empty record must fail")
	}
	if _, _, err := r.Add(make([]byte, MaxChunkPlaintext+1)); err == nil {
		t.Fatal("oversized chunk must fail")
	}
}

func TestPrologue(t *testing.T) {
	var room [32]byte
	copy(room[:], seq(32))
	p := Prologue(ModeSession, room)
	golden(t, "prologue_session.hex", []byte(hex.EncodeToString(p)))
	if !bytes.HasPrefix(p, []byte("ScreenBridge/1")) || p[14] != ModeSession || len(p) != 14+1+32 {
		t.Fatalf("bad prologue %x", p)
	}
}

func testPairing() PairingPayload {
	var pp PairingPayload
	pp.Relay = "wss://relay.example.com"
	pp.Token = "tok_ABCdef0123456789-_abcdefghijklmnop"
	pp.Name = "Jesse-PC"
	copy(pp.PCKey[:], seq(32))
	copy(pp.PSK[:], seq(64)[32:])
	return pp
}

func TestPairingRoundTrip(t *testing.T) {
	pp := testPairing()
	s, err := pp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "pairing.txt", []byte(s))
	if !strings.HasPrefix(s, "SB1:") {
		t.Fatalf("missing prefix: %s", s)
	}
	got, err := ParsePairing(s)
	if err != nil {
		t.Fatal(err)
	}
	if got != pp {
		t.Fatalf("got %+v", got)
	}
	room := PairingRoom(pp.PSK)
	golden(t, "pairing_room.hex", []byte(hex.EncodeToString(room[:])))
}

func TestParsePairingRejectsBadInput(t *testing.T) {
	enc := func(mut func(*PairingPayload)) string {
		pp := testPairing()
		mut(&pp)
		s, err := pp.encodeUnchecked()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cases := map[string]string{
		"no prefix":           "SB2:abc",
		"not base64":          "SB1:***",
		"not json":            "SB1:aGVsbG8",
		"http relay":          enc(func(p *PairingPayload) { p.Relay = "http://relay.example.com" }),
		"plain ws remote":     enc(func(p *PairingPayload) { p.Relay = "ws://relay.example.com" }),
		"relay with userinfo": enc(func(p *PairingPayload) { p.Relay = "wss://u:p@relay.example.com" }),
		"relay with query":    enc(func(p *PairingPayload) { p.Relay = "wss://relay.example.com/?x=1" }),
		"zero key":            enc(func(p *PairingPayload) { p.PCKey = [32]byte{} }),
		"zero psk":            enc(func(p *PairingPayload) { p.PSK = [32]byte{} }),
		"control char name":   enc(func(p *PairingPayload) { p.Name = "PC\x00evil" }),
		"long name":           enc(func(p *PairingPayload) { p.Name = strings.Repeat("x", 65) }),
		"long token":          enc(func(p *PairingPayload) { p.Token = strings.Repeat("x", 257) }),
		"too long overall":    "SB1:" + strings.Repeat("A", 2048),
	}
	for name, s := range cases {
		if _, err := ParsePairing(s); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Plain ws:// is allowed only to loopback (development).
	if _, err := ParsePairing(enc(func(p *PairingPayload) { p.Relay = "ws://127.0.0.1:8080" })); err != nil {
		t.Fatalf("loopback ws should be accepted: %v", err)
	}
}

func TestValidRoomID(t *testing.T) {
	var r [32]byte
	copy(r[:], seq(32))
	s := EncodeRoom(r)
	got, err := DecodeRoom(s)
	if err != nil || got != r {
		t.Fatal("room round trip failed")
	}
	if _, err := DecodeRoom("abc"); err == nil {
		t.Fatal("short room must fail")
	}
}

// Review M8: bidi overrides and zero-width characters could disguise a device
// name in the pairing prompt.
func TestValidateNameRejectsFormatCharacters(t *testing.T) {
	for _, n := range []string{"iPhone\u202eenohP", "a\u200bb", "x\ufeff"} {
		if ValidateName(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	if ValidateName("iPhone von Jesse Hämmerle") != nil {
		t.Error("normal name rejected")
	}
}

// Review M6: names from the phone are sanitized instead of making the PC
// silently ignore the pairing attempt.
func TestSanitizeName(t *testing.T) {
	cases := map[string]string{
		"  iPhone\u202e  ":      "iPhone",
		"":                      "iPhone",
		"\u200b\u0007":          "iPhone",
		strings.Repeat("ä", 40): strings.Repeat("ä", 32), // 64 bytes, cut at a rune boundary
	}
	for in, want := range cases {
		if got := SanitizeName(in, "iPhone"); got != want || ValidateName(got) != nil {
			t.Errorf("SanitizeName(%q) = %q, want %q", in, got, want)
		}
	}
}
