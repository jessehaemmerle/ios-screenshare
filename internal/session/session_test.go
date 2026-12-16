package session

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
)

type vector struct {
	Protocol         string   `json:"protocol_name"`
	InitPrologue     string   `json:"init_prologue"`
	InitStatic       string   `json:"init_static"`
	InitEphemeral    string   `json:"init_ephemeral"`
	InitRemoteStatic string   `json:"init_remote_static"`
	InitPSKs         []string `json:"init_psks"`
	RespPrologue     string   `json:"resp_prologue"`
	RespStatic       string   `json:"resp_static"`
	RespEphemeral    string   `json:"resp_ephemeral"`
	RespPSKs         []string `json:"resp_psks"`
	HandshakeHash    string   `json:"handshake_hash"`
	Messages         []struct {
		Payload    string `json:"payload"`
		Ciphertext string `json:"ciphertext"`
	} `json:"messages"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func keypairFromHex(t *testing.T, s string) Keypair {
	t.Helper()
	kp, err := KeypairFromPrivate(unhex(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func optPSK(t *testing.T, list []string) *[32]byte {
	if len(list) == 0 {
		return nil
	}
	var k [32]byte
	copy(k[:], unhex(t, list[0]))
	return &k
}

// TestNoiseVectors runs the official cacophony vectors for both patterns we
// use through our own wrapper (not only through the library).
func TestNoiseVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/noise/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Vectors []vector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != 2 {
		t.Fatalf("expected 2 vectors, got %d", len(file.Vectors))
	}
	for _, v := range file.Vectors {
		t.Run(v.Protocol, func(t *testing.T) {
			var remote [32]byte
			copy(remote[:], unhex(t, v.InitRemoteStatic))
			ie := keypairFromHex(t, v.InitEphemeral)
			re := keypairFromHex(t, v.RespEphemeral)
			ini, err := newInitiator(unhex(t, v.InitPrologue), keypairFromHex(t, v.InitStatic), remote, optPSK(t, v.InitPSKs), &ie)
			if err != nil {
				t.Fatal(err)
			}
			res, err := newResponder(unhex(t, v.RespPrologue), keypairFromHex(t, v.RespStatic), optPSK(t, v.RespPSKs), &re)
			if err != nil {
				t.Fatal(err)
			}

			m0 := v.Messages[0]
			ct, err := ini.WriteMessage1(unhex(t, m0.Payload))
			if err != nil || !bytes.Equal(ct, unhex(t, m0.Ciphertext)) {
				t.Fatalf("msg1 mismatch: %x err=%v", ct, err)
			}
			pt, peer, err := res.ReadMessage1(ct)
			if err != nil || !bytes.Equal(pt, unhex(t, m0.Payload)) {
				t.Fatalf("read msg1: %v", err)
			}
			if !bytes.Equal(peer[:], ini.local.Public) {
				t.Fatal("responder learned wrong initiator static key")
			}

			m1 := v.Messages[1]
			ct, rt, err := res.WriteMessage2(unhex(t, m1.Payload))
			if err != nil || !bytes.Equal(ct, unhex(t, m1.Ciphertext)) {
				t.Fatalf("msg2 mismatch: %x err=%v", ct, err)
			}
			pt, it, err := ini.ReadMessage2(ct)
			if err != nil || !bytes.Equal(pt, unhex(t, m1.Payload)) {
				t.Fatalf("read msg2: %v", err)
			}
			if hex.EncodeToString(ini.hs.ChannelBinding()) != v.HandshakeHash {
				t.Fatal("handshake hash mismatch")
			}

			// Transport messages alternate initiator → responder → initiator ...
			for i, m := range v.Messages[2:] {
				send, recv := it, rt
				if i%2 == 1 {
					send, recv = rt, it
				}
				ct, err := send.Seal(unhex(t, m.Payload))
				if err != nil || !bytes.Equal(ct, unhex(t, m.Ciphertext)) {
					t.Fatalf("transport %d mismatch", i)
				}
				pt, err := recv.Open(ct)
				if err != nil || !bytes.Equal(pt, unhex(t, m.Payload)) {
					t.Fatalf("transport %d open: %v", i, err)
				}
			}
		})
	}
}

func mustKeypair(t *testing.T) Keypair {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func randRoom(t *testing.T) [32]byte {
	var r [32]byte
	rand.Read(r[:])
	return r
}

func pub(kp Keypair) [32]byte {
	var p [32]byte
	copy(p[:], kp.Public)
	return p
}

func TestSessionHandshakeAndTransport(t *testing.T) {
	phone, pc := mustKeypair(t), mustKeypair(t)
	room := randRoom(t)
	ini, err := NewInitiator(proto.ModeSession, room, phone, pub(pc), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewResponder(proto.ModeSession, room, pc, nil)
	if err != nil {
		t.Fatal(err)
	}
	m1, _ := ini.WriteMessage1(nil)
	_, peer, err := res.ReadMessage1(m1)
	if err != nil || peer != pub(phone) {
		t.Fatalf("read1: %v", err)
	}
	m2, rt, err := res.WriteMessage2(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, it, err := ini.ReadMessage2(m2)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ct, _ := it.Seal([]byte("frame"))
		pt, err := rt.Open(ct)
		if err != nil || string(pt) != "frame" {
			t.Fatal("phone→pc failed")
		}
		ct, _ = rt.Seal([]byte("ctl"))
		pt, err = it.Open(ct)
		if err != nil || string(pt) != "ctl" {
			t.Fatal("pc→phone failed")
		}
	}
}

func TestInitiatorRejectsImpostorResponder(t *testing.T) {
	phone, pc, mallory := mustKeypair(t), mustKeypair(t), mustKeypair(t)
	room := randRoom(t)
	ini, _ := NewInitiator(proto.ModeSession, room, phone, pub(pc), nil)
	m1, _ := ini.WriteMessage1(nil)
	// Mallory (e.g. a malicious relay) answers instead of the real PC.
	res, _ := NewResponder(proto.ModeSession, room, mallory, nil)
	if _, _, err := res.ReadMessage1(m1); err == nil {
		t.Fatal("msg1 encrypted to the PC's key must not decrypt for another key")
	}
}

func TestPrologueMismatchFails(t *testing.T) {
	phone, pc := mustKeypair(t), mustKeypair(t)
	ini, _ := NewInitiator(proto.ModeSession, randRoom(t), phone, pub(pc), nil)
	res, _ := NewResponder(proto.ModeSession, randRoom(t), pc, nil)
	m1, _ := ini.WriteMessage1(nil)
	if _, _, err := res.ReadMessage1(m1); err == nil {
		t.Fatal("different rooms must not complete a handshake")
	}
}

func TestPairingRequiresCorrectPSK(t *testing.T) {
	phone, pc := mustKeypair(t), mustKeypair(t)
	room := randRoom(t)
	var psk, wrong [32]byte
	rand.Read(psk[:])
	rand.Read(wrong[:])

	ini, _ := NewInitiator(proto.ModePairing, room, phone, pub(pc), &wrong)
	res, _ := NewResponder(proto.ModePairing, room, pc, &psk)
	m1, _ := ini.WriteMessage1([]byte(`{"name":"x"}`))
	if _, _, err := res.ReadMessage1(m1); err == nil {
		t.Fatal("wrong psk must be detected on the first message (psk1)")
	}

	ini, _ = NewInitiator(proto.ModePairing, room, phone, pub(pc), &psk)
	res, _ = NewResponder(proto.ModePairing, room, pc, &psk)
	m1, _ = ini.WriteMessage1([]byte(`{"name":"x"}`))
	payload, peer, err := res.ReadMessage1(m1)
	if err != nil || string(payload) != `{"name":"x"}` || peer != pub(phone) {
		t.Fatalf("pairing read1: %v", err)
	}
	m2, _, err := res.WriteMessage2([]byte(`{"room":"r"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p, _, err := ini.ReadMessage2(m2); err != nil || string(p) != `{"room":"r"}` {
		t.Fatalf("pairing read2: %v", err)
	}
}

func TestModeAndPSKMustAgree(t *testing.T) {
	kp := mustKeypair(t)
	var psk [32]byte
	if _, err := NewResponder(proto.ModePairing, randRoom(t), kp, nil); err == nil {
		t.Fatal("pairing without psk must fail")
	}
	if _, err := NewResponder(proto.ModeSession, randRoom(t), kp, &psk); err == nil {
		t.Fatal("session with psk must fail")
	}
	if _, err := NewInitiator(0x7f, randRoom(t), kp, pub(kp), nil); err == nil {
		t.Fatal("unknown mode must fail")
	}
}

func TestTransportRejectsReplayAndTampering(t *testing.T) {
	phone, pc := mustKeypair(t), mustKeypair(t)
	room := randRoom(t)
	ini, _ := NewInitiator(proto.ModeSession, room, phone, pub(pc), nil)
	res, _ := NewResponder(proto.ModeSession, room, pc, nil)
	m1, _ := ini.WriteMessage1(nil)
	res.ReadMessage1(m1)
	m2, rt, _ := res.WriteMessage2(nil)
	_, it, _ := ini.ReadMessage2(m2)

	ct, _ := it.Seal([]byte("a"))
	if _, err := rt.Open(ct); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Open(ct); err == nil {
		t.Fatal("replayed ciphertext must fail")
	}
	ct2, _ := it.Seal([]byte("b"))
	ct2[len(ct2)-1] ^= 1
	if _, err := rt.Open(ct2); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	if _, err := it.Seal(make([]byte, proto.MaxChunkPlaintext+1)); err == nil {
		t.Fatal("oversized plaintext must be refused")
	}
}

func TestHandshakeStepsCannotBeReordered(t *testing.T) {
	phone, pc := mustKeypair(t), mustKeypair(t)
	ini, _ := NewInitiator(proto.ModeSession, randRoom(t), phone, pub(pc), nil)
	if _, _, err := ini.ReadMessage2([]byte{1, 2, 3}); err == nil {
		t.Fatal("reading msg2 before writing msg1 must fail")
	}
	res, _ := NewResponder(proto.ModeSession, randRoom(t), pc, nil)
	if _, _, err := res.WriteMessage2(nil); err == nil {
		t.Fatal("writing msg2 before reading msg1 must fail")
	}
}

func TestFingerprintIsStableAndShort(t *testing.T) {
	kp := mustKeypair(t)
	a, b := Fingerprint(pub(kp)), Fingerprint(pub(kp))
	if a != b || len(a) != 14 { // "XXXX-XXXX-XXXX"
		t.Fatalf("fingerprint %q", a)
	}
}

func TestFingerprintGolden(t *testing.T) {
	var k [32]byte
	for i := range k {
		k[i] = byte(i*7 + 3)
	}
	got := Fingerprint(k)
	want, err := os.ReadFile("../../testdata/golden/fingerprint.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("fingerprint %q, golden %q", got, want)
	}
}
