// Package phonesim simulates the iPhone side of ScreenBridge. It is used by
// tests and by cmd/phonesim for manual and browser end-to-end testing; it
// speaks exactly the protocol the iOS broadcast extension speaks.
package phonesim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/link"
	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
)

// Phone is a simulated iPhone identity.
type Phone struct {
	name string
	key  session.Keypair
}

// NewPhone creates a phone with a fresh static key.
func NewPhone(name string) (*Phone, error) {
	kp, err := session.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	return &Phone{name: name, key: kp}, nil
}

// NewPhoneWithKey restores a phone identity.
func NewPhoneWithKey(name string, priv []byte) (*Phone, error) {
	kp, err := session.KeypairFromPrivate(priv)
	if err != nil {
		return nil, err
	}
	return &Phone{name: name, key: kp}, nil
}

// PrivateKey returns the static private key (for persisting the simulator).
func (p *Phone) PrivateKey() []byte { return append([]byte(nil), p.key.Private...) }

// PublicKey returns the phone's static public key.
func (p *Phone) PublicKey() [32]byte {
	var k [32]byte
	copy(k[:], p.key.Public)
	return k
}

// Pairing is what a phone stores after pairing.
type Pairing struct {
	Relay  string
	Token  string
	PCName string
	PCKey  [32]byte
	Room   [32]byte
}

// DeviceID is the viewer's local ID for this pairing.
func (p *Pairing) DeviceID() string { return proto.DeviceID(p.Room) }

// Pair performs the pairing handshake for a scanned QR code.
func (p *Phone) Pair(ctx context.Context, qr string) (*Pairing, error) {
	pp, err := proto.ParsePairing(qr)
	if err != nil {
		return nil, err
	}
	return p.PairInRoom(ctx, qr, proto.PairingRoom(pp.PSK))
}

// PairInRoom is Pair with an explicit rendezvous room (tests only).
func (p *Phone) PairInRoom(ctx context.Context, qr string, room [32]byte) (*Pairing, error) {
	pp, err := proto.ParsePairing(qr)
	if err != nil {
		return nil, err
	}
	conn, err := link.Dial(ctx, pp.Relay, pp.Token, room, link.RolePhone)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	ini, err := session.NewInitiator(proto.ModePairing, room, p.key, pp.PCKey, &pp.PSK)
	if err != nil {
		return nil, err
	}
	sent := false
	for {
		in, err := conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		switch {
		case in.Presence != nil && *in.Presence && !sent:
			req, _ := json.Marshal(proto.PairingRequest{Name: p.name})
			m1, err := ini.WriteMessage1(req)
			if err != nil {
				return nil, err
			}
			if err := conn.Send(ctx, proto.KindPairHS1, m1); err != nil {
				return nil, err
			}
			sent = true
		case in.Presence != nil && !*in.Presence && sent:
			return nil, errors.New("pairing rejected or viewer left")
		case in.Kind == proto.KindPairHS2 && sent:
			payload, _, err := ini.ReadMessage2(in.Payload)
			if err != nil {
				return nil, fmt.Errorf("pairing: %w", err)
			}
			var acc proto.PairingAccept
			if err := json.Unmarshal(payload, &acc); err != nil {
				return nil, errors.New("pairing: bad accept payload")
			}
			r, err := proto.DecodeRoom(acc.Room)
			if err != nil {
				return nil, err
			}
			if err := proto.ValidateName(acc.Name); err != nil {
				return nil, err
			}
			return &Pairing{Relay: pp.Relay, Token: pp.Token, PCName: acc.Name, PCKey: pp.PCKey, Room: r}, nil
		}
	}
}

// TestConfig is a fixed video config used by tests.
func TestConfig() proto.VideoConfig {
	return proto.VideoConfig{Codec: proto.CodecH264, Width: 1280, Height: 2770, AVCC: []byte{1, 0x64, 0, 0x1f, 0xff, 0xe1, 0, 0}}
}

// TestFrame is a deterministic fake frame used by tests.
func TestFrame(key bool, i int) proto.VideoFrame {
	return proto.VideoFrame{Key: key, Orientation: 1, TimestampUS: uint64(i)*33333 + 1, Data: []byte(fmt.Sprintf("frame-%d", i))}
}

// StreamOptions configures Stream.
type StreamOptions struct {
	Backoff  time.Duration
	Config   *proto.VideoConfig      // default TestConfig()
	Keyframe func() proto.VideoFrame // default TestFrame(true, 0)
	Info     proto.Control           // sent at session start; default info{name}
	Silent   bool                    // complete handshakes but never send records (tests)
}

// Stream is a running simulated broadcast.
type Stream struct {
	frames   chan proto.VideoFrame
	controls chan proto.Control
	sessions atomic.Int32
}

// Send queues a frame; it is dropped if no viewer session is up.
func (s *Stream) Send(f proto.VideoFrame) { s.frames <- f }

// Controls delivers control messages received from the viewer.
func (s *Stream) Controls() <-chan proto.Control { return s.controls }

// Sessions counts completed handshakes.
func (s *Stream) Sessions() int { return int(s.sessions.Load()) }

// Stream connects to the session room and serves viewers until ctx ends.
func (p *Phone) Stream(ctx context.Context, pr *Pairing, opts StreamOptions) *Stream {
	if opts.Backoff == 0 {
		opts.Backoff = time.Second
	}
	if opts.Config == nil {
		c := TestConfig()
		opts.Config = &c
	}
	if opts.Keyframe == nil {
		opts.Keyframe = func() proto.VideoFrame { return TestFrame(true, 0) }
	}
	if opts.Info.T == "" {
		opts.Info = proto.Control{T: "info", Name: p.name, Model: "Simulator", OS: "phonesim"}
	}
	s := &Stream{frames: make(chan proto.VideoFrame), controls: make(chan proto.Control, 64)}
	go func() {
		for ctx.Err() == nil {
			conn, err := link.Dial(ctx, pr.Relay, pr.Token, pr.Room, link.RolePhone)
			if err == nil {
				p.serve(ctx, conn, pr, opts, s)
				conn.Close()
			}
			select {
			case <-ctx.Done():
			case <-time.After(opts.Backoff):
			}
		}
	}()
	return s
}

func (p *Phone) serve(ctx context.Context, conn *link.Conn, pr *Pairing, opts StreamOptions, s *Stream) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go conn.KeepAlive(ctx, 15*time.Second)
	incoming := make(chan link.Incoming)
	go func() {
		defer cancel()
		for {
			in, err := conn.Read(ctx)
			if err != nil {
				return
			}
			select {
			case incoming <- in:
			case <-ctx.Done():
				return
			}
		}
	}()

	var (
		ini *session.Initiator
		t   *session.Transport
		ra  = proto.NewReassembler(proto.MaxRecord)
	)
	sendRec := func(rec []byte) bool {
		return t != nil && conn.SendRecord(ctx, t, rec) == nil
	}
	sendCtl := func(c proto.Control) bool {
		b, err := proto.MarshalControl(c)
		return err == nil && sendRec(b)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-s.frames:
			sendRec(f.Marshal())
		case in := <-incoming:
			switch {
			case in.Presence != nil && *in.Presence:
				t = nil
				var err error
				if ini, err = session.NewInitiator(proto.ModeSession, pr.Room, p.key, pr.PCKey, nil); err != nil {
					return
				}
				m1, err := ini.WriteMessage1(nil)
				if err != nil || conn.Send(ctx, proto.KindSessionHS1, m1) != nil {
					return
				}
			case in.Presence != nil:
				ini, t = nil, nil
			case in.Kind == proto.KindSessionHS2 && ini != nil:
				_, tr, err := ini.ReadMessage2(in.Payload)
				ini = nil
				if err != nil {
					continue
				}
				t = tr
				ra = proto.NewReassembler(proto.MaxRecord)
				s.sessions.Add(1)
				if opts.Silent {
					continue
				}
				sendCtl(opts.Info)
				sendRec(opts.Config.Marshal())
				sendRec(opts.Keyframe().Marshal())
			case in.Kind == proto.KindTransport && t != nil:
				pt, err := t.Open(in.Payload)
				if err != nil {
					return // broken session: reconnect
				}
				rec, done, err := ra.Add(pt)
				if err != nil {
					return
				}
				if !done {
					continue
				}
				c, err := proto.ParseControl(rec)
				if err != nil {
					continue
				}
				select {
				case s.controls <- c:
				default:
				}
				switch c.T {
				case "ping":
					sendCtl(proto.Control{T: "pong", ID: c.ID})
				case "keyframe":
					sendRec(opts.Keyframe().Marshal())
				}
			}
		}
	}
}
