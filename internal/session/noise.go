// Package session wraps the Noise handshakes ScreenBridge uses:
//
//	pairing: Noise_IKpsk1_25519_AESGCM_SHA256 (psk = one-time QR secret)
//	session: Noise_IK_25519_AESGCM_SHA256     (both static keys pinned)
//
// The iPhone is always the initiator, the viewer always the responder.
package session

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
)

// Keypair is an X25519 key pair.
type Keypair = noise.DHKey

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)

// GenerateKeypair creates a fresh X25519 key pair from crypto/rand.
func GenerateKeypair() (Keypair, error) { return noise.DH25519.GenerateKeypair(rand.Reader) }

// KeypairFromPrivate rebuilds a key pair from a stored private key.
func KeypairFromPrivate(priv []byte) (Keypair, error) {
	if len(priv) != 32 {
		return Keypair{}, errors.New("session: private key must be 32 bytes")
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{Private: append([]byte(nil), priv...), Public: pub}, nil
}

func checkMode(mode byte, psk *[32]byte) error {
	switch mode {
	case proto.ModeSession:
		if psk != nil {
			return errors.New("session: session mode takes no psk")
		}
	case proto.ModePairing:
		if psk == nil {
			return errors.New("session: pairing mode requires a psk")
		}
	default:
		return fmt.Errorf("session: unknown mode %d", mode)
	}
	return nil
}

func config(prologue []byte, local Keypair, initiator bool, psk *[32]byte, eph *Keypair) noise.Config {
	c := noise.Config{
		CipherSuite:   suite,
		Random:        rand.Reader,
		Pattern:       noise.HandshakeIK,
		Initiator:     initiator,
		Prologue:      prologue,
		StaticKeypair: local,
	}
	if psk != nil {
		c.PresharedKey = append([]byte(nil), psk[:]...)
		c.PresharedKeyPlacement = 1
	}
	if eph != nil {
		// Test vectors only: flynn/noise draws the ephemeral private key from
		// Random, so a reader over the fixed key reproduces the vector.
		c.Random = bytes.NewReader(eph.Private)
	}
	return c
}

// Initiator runs the iPhone side of a handshake.
type Initiator struct {
	hs    *noise.HandshakeState
	local Keypair
	step  int
}

// NewInitiator prepares a handshake to the viewer whose static key is remote.
func NewInitiator(mode byte, room [32]byte, local Keypair, remote [32]byte, psk *[32]byte) (*Initiator, error) {
	if err := checkMode(mode, psk); err != nil {
		return nil, err
	}
	return newInitiator(proto.Prologue(mode, room), local, remote, psk, nil)
}

func newInitiator(prologue []byte, local Keypair, remote [32]byte, psk *[32]byte, eph *Keypair) (*Initiator, error) {
	c := config(prologue, local, true, psk, eph)
	c.PeerStatic = append([]byte(nil), remote[:]...)
	hs, err := noise.NewHandshakeState(c)
	if err != nil {
		return nil, err
	}
	return &Initiator{hs: hs, local: local}, nil
}

// WriteMessage1 produces "-> e, es, s, ss[, psk]" with an encrypted payload.
func (i *Initiator) WriteMessage1(payload []byte) ([]byte, error) {
	if i.step != 0 {
		return nil, errors.New("session: message 1 already written")
	}
	i.step = 1
	msg, _, _, err := i.hs.WriteMessage(nil, payload)
	return msg, err
}

// ReadMessage2 consumes "<- e, ee, se" and returns the transport.
func (i *Initiator) ReadMessage2(msg []byte) ([]byte, *Transport, error) {
	if i.step != 1 {
		return nil, nil, errors.New("session: message 2 out of order")
	}
	i.step = 2
	payload, cs0, cs1, err := i.hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, nil, err
	}
	if cs0 == nil || cs1 == nil {
		return nil, nil, errors.New("session: handshake incomplete")
	}
	return payload, &Transport{send: cs0, recv: cs1}, nil
}

// Responder runs the viewer side of a handshake.
type Responder struct {
	hs   *noise.HandshakeState
	step int
}

// NewResponder prepares to accept a handshake in the given mode and room.
func NewResponder(mode byte, room [32]byte, local Keypair, psk *[32]byte) (*Responder, error) {
	if err := checkMode(mode, psk); err != nil {
		return nil, err
	}
	return newResponder(proto.Prologue(mode, room), local, psk, nil)
}

func newResponder(prologue []byte, local Keypair, psk *[32]byte, eph *Keypair) (*Responder, error) {
	hs, err := noise.NewHandshakeState(config(prologue, local, false, psk, eph))
	if err != nil {
		return nil, err
	}
	return &Responder{hs: hs}, nil
}

// ReadMessage1 authenticates message 1 and returns its payload and the
// initiator's static key. The caller MUST check that key (pinning) before
// calling WriteMessage2.
func (r *Responder) ReadMessage1(msg []byte) ([]byte, [32]byte, error) {
	var peer [32]byte
	if r.step != 0 {
		return nil, peer, errors.New("session: message 1 already read")
	}
	r.step = 1
	payload, _, _, err := r.hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, peer, err
	}
	copy(peer[:], r.hs.PeerStatic())
	return payload, peer, nil
}

// WriteMessage2 answers and returns the transport.
func (r *Responder) WriteMessage2(payload []byte) ([]byte, *Transport, error) {
	if r.step != 1 {
		return nil, nil, errors.New("session: message 2 out of order")
	}
	r.step = 2
	msg, cs0, cs1, err := r.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, nil, err
	}
	if cs0 == nil || cs1 == nil {
		return nil, nil, errors.New("session: handshake incomplete")
	}
	return msg, &Transport{send: cs1, recv: cs0}, nil
}

// Transport encrypts and decrypts in-order transport messages. Seal and Open
// are each safe for use by one goroutine at a time and independent of each
// other.
type Transport struct {
	smu, rmu   sync.Mutex
	send, recv *noise.CipherState
}

// Seal encrypts one chunk plaintext (at most proto.MaxChunkPlaintext bytes).
func (t *Transport) Seal(pt []byte) ([]byte, error) {
	if len(pt) > proto.MaxChunkPlaintext {
		return nil, errors.New("session: plaintext too large")
	}
	t.smu.Lock()
	defer t.smu.Unlock()
	return t.send.Encrypt(nil, nil, pt)
}

// Open authenticates and decrypts the next transport message. A failure
// means the session is broken and must be torn down.
func (t *Transport) Open(ct []byte) ([]byte, error) {
	if len(ct) > proto.MaxNoiseMessage {
		return nil, errors.New("session: ciphertext too large")
	}
	t.rmu.Lock()
	defer t.rmu.Unlock()
	return t.recv.Decrypt(nil, nil, ct)
}

const fpAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32

// Fingerprint renders the first 60 bits of SHA-256(pub) as "XXXX-XXXX-XXXX"
// for out-of-band comparison during pairing.
func Fingerprint(pub [32]byte) string {
	h := sha256.Sum256(pub[:])
	v := binary.BigEndian.Uint64(h[:8])
	out := make([]byte, 0, 14)
	for i := 0; i < 12; i++ {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, fpAlphabet[(v>>(59-5*uint(i)))&31])
	}
	return string(out)
}
