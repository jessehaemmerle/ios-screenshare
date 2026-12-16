package viewer

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/phonesim"
	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/relay"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
	"github.com/jessehaemmerle/ios-screenshare/internal/store"
)

const token = "test-token-test-token-test-token-1234"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// relayServer runs a real relay on a fixed loopback address so it can be
// restarted on the same address.
type relayServer struct {
	addr  string
	srv   *http.Server
	mu    sync.Mutex
	conns []net.Conn
}

// kill simulates a relay crash: listener and all hijacked WebSockets die.
func (r *relayServer) kill() {
	r.srv.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		c.Close()
	}
}

func startRelay(t *testing.T, addr string) *relayServer {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	var err error
	for i := 0; i < 50; i++ { // the port may linger briefly after a restart
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	r := &relayServer{addr: ln.Addr().String()}
	r.srv = &http.Server{
		Handler: relay.NewServer(relay.Config{AccessToken: token, Logger: quiet, IdleTimeout: 3 * time.Second}),
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateNew {
				r.mu.Lock()
				r.conns = append(r.conns, c)
				r.mu.Unlock()
			}
		},
	}
	go r.srv.Serve(ln)
	t.Cleanup(r.kill)
	return r
}

func (r *relayServer) url() string { return "ws://" + r.addr }

// recorder is a Sink that keeps everything it is told.
type recorder struct {
	mu       sync.Mutex
	configs  []proto.VideoConfig
	frames   []proto.VideoFrame
	pairings chan PairingEvent
	status   map[string]Status
	changed  chan struct{}
}

func newRecorder() *recorder {
	return &recorder{pairings: make(chan PairingEvent, 16), status: map[string]Status{}, changed: make(chan struct{}, 1)}
}

func (r *recorder) poke() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *recorder) DeviceStatus(id string, s Status) {
	r.mu.Lock()
	r.status[id] = s
	r.mu.Unlock()
	r.poke()
}
func (r *recorder) VideoConfig(id string, c proto.VideoConfig) {
	r.mu.Lock()
	r.configs = append(r.configs, c)
	r.mu.Unlock()
	r.poke()
}
func (r *recorder) VideoFrame(id string, f proto.VideoFrame) {
	r.mu.Lock()
	r.frames = append(r.frames, f)
	r.mu.Unlock()
	r.poke()
}
func (r *recorder) Pairing(ev PairingEvent) {
	if ev.State != PairingWaiting { // progress hint for the UI only
		r.pairings <- ev
	}
}
func (r *recorder) DevicesChanged() { r.poke() }

func (r *recorder) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		r.mu.Lock()
		ok := cond()
		r.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-r.changed:
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func (r *recorder) nextPairing(t *testing.T) PairingEvent {
	t.Helper()
	select {
	case ev := <-r.pairings:
		return ev
	case <-time.After(10 * time.Second):
		t.Fatal("no pairing event")
	}
	return PairingEvent{}
}

func newManager(t *testing.T, rs *relayServer, opts ...func(*Options)) (*Manager, *recorder, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.bin")
	rec := newRecorder()
	o := Options{StatePath: path, Logger: quiet, Backoff: 100 * time.Millisecond}
	for _, f := range opts {
		f(&o)
	}
	m, err := NewManager(o, rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Configure(rs.url(), token, "Test-PC"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); m.Wait() })
	m.Start(ctx)
	return m, rec, path
}

// pair runs a full pairing between m and a new simulated phone.
func pair(t *testing.T, m *Manager, rec *recorder, name string) (*phonesim.Phone, *phonesim.Pairing) {
	t.Helper()
	qr, _, err := m.StartPairing()
	if err != nil {
		t.Fatal(err)
	}
	phone, err := phonesim.NewPhone(name)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		p   *phonesim.Pairing
		err error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p, err := phone.Pair(ctx, qr)
		done <- result{p, err}
	}()
	ev := rec.nextPairing(t)
	if ev.State != PairingConfirm || ev.DeviceName != name || ev.Fingerprint != session.Fingerprint(phone.PublicKey()) {
		t.Fatalf("unexpected pairing event %+v", ev)
	}
	if err := m.ConfirmPairing(true); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("phone pairing: %v", res.err)
	}
	if ev := rec.nextPairing(t); ev.State != PairingDone {
		t.Fatalf("want done, got %+v", ev)
	}
	return phone, res.p
}

func runPhone(t *testing.T, phone *phonesim.Phone, p *phonesim.Pairing) (*phonesim.Stream, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := phone.Stream(ctx, p, phonesim.StreamOptions{Backoff: 100 * time.Millisecond})
	t.Cleanup(cancel)
	return s, cancel
}

func TestPairThenStream(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, path := newManager(t, rs)
	phone, p := pair(t, m, rec, "Test iPhone")

	if p.PCName != "Test-PC" || p.Relay != rs.url() {
		t.Fatalf("phone got %+v", p)
	}
	st, err := store.Load(path)
	if err != nil || len(st.Devices) != 1 || st.Devices[0].Name != "Test iPhone" || st.Devices[0].Room != p.Room {
		t.Fatalf("device not persisted: %+v %v", st, err)
	}

	s, _ := runPhone(t, phone, p)
	rec.waitFor(t, "config and keyframe", func() bool { return len(rec.configs) >= 1 && len(rec.frames) >= 1 })
	for i := 0; i < 5; i++ {
		s.Send(phonesim.TestFrame(false, i))
	}
	rec.waitFor(t, "5 more frames", func() bool { return len(rec.frames) >= 6 })
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !rec.frames[0].Key {
		t.Fatal("first frame after session start must be a keyframe")
	}
	want := phonesim.TestFrame(false, 4)
	got := rec.frames[5]
	if got.TimestampUS != want.TimestampUS || string(got.Data) != string(want.Data) {
		t.Fatal("frame content differs")
	}
	if rec.configs[0].Width != phonesim.TestConfig().Width {
		t.Fatal("config differs")
	}
}

func TestLargeKeyframeIsChunked(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	phone, p := pair(t, m, rec, "iPhone")
	s, _ := runPhone(t, phone, p)
	rec.waitFor(t, "session", func() bool { return len(rec.frames) >= 1 })
	big := phonesim.TestFrame(true, 99)
	big.Data = []byte(strings.Repeat("x", 300000))
	s.Send(big)
	rec.waitFor(t, "big frame", func() bool { return len(rec.frames) >= 2 })
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.frames[1].Data) != 300000 {
		t.Fatalf("got %d bytes", len(rec.frames[1].Data))
	}
}

func TestViewerJoiningMidStreamGetsConfigAndKeyframe(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	phone, p := pair(t, m, rec, "iPhone")
	m.StopDevice(p.DeviceID())

	s, _ := runPhone(t, phone, p)
	for i := 0; i < 10; i++ { // streamed while nobody watches: dropped by the phone
		s.Send(phonesim.TestFrame(false, i))
	}
	rec.mu.Lock()
	rec.frames, rec.configs = nil, nil
	rec.mu.Unlock()

	m.StartDevice(p.DeviceID())
	rec.waitFor(t, "config and keyframe", func() bool { return len(rec.configs) >= 1 && len(rec.frames) >= 1 })
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !rec.frames[0].Key {
		t.Fatal("first frame for a late viewer must be a keyframe")
	}
}

func TestReconnectAfterRelayRestart(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	phone, p := pair(t, m, rec, "iPhone")
	s, _ := runPhone(t, phone, p)
	rec.waitFor(t, "first session", func() bool { return len(rec.frames) >= 1 })

	rs.kill()
	rec.mu.Lock()
	rec.frames = nil
	rec.mu.Unlock()
	startRelay(t, rs.addr)

	rec.waitFor(t, "new session keyframe", func() bool { return len(rec.frames) >= 1 })
	s.Send(phonesim.TestFrame(false, 1))
	rec.waitFor(t, "frame after reconnect", func() bool { return len(rec.frames) >= 2 })
}

func TestUnknownPhoneKeyIsRejected(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	_, p := pair(t, m, rec, "iPhone")

	// An attacker who learned the session room (but not the phone's key).
	impostor, _ := phonesim.NewPhone("Mallory")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ip := *p
	is := impostor.Stream(ctx, &ip, phonesim.StreamOptions{Backoff: 100 * time.Millisecond})
	<-ctx.Done()
	if is.Sessions() != 0 {
		t.Fatal("impostor must never complete a session")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.frames) != 0 {
		t.Fatal("viewer accepted frames from an unknown key")
	}
}

func TestPairingWithWrongSecretFailsWithoutPrompt(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	qr, _, err := m.StartPairing()
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := proto.ParsePairing(qr)
	pp.PSK[0] ^= 0xff
	forged, _ := pp.Encode()
	// Same room as the real code (attacker would need the real psk to know it);
	// here we force the room to test that the psk itself is checked.
	phone, _ := phonesim.NewPhone("Mallory")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := phone.PairInRoom(ctx, forged, proto.PairingRoom(mustPSK(t, qr))); err == nil {
		t.Fatal("pairing with a wrong psk must fail")
	}
	select {
	case ev := <-rec.pairings:
		t.Fatalf("no prompt expected, got %+v", ev)
	default:
	}
}

func mustPSK(t *testing.T, qr string) [32]byte {
	pp, err := proto.ParsePairing(qr)
	if err != nil {
		t.Fatal(err)
	}
	return pp.PSK
}

func TestRejectedPairingSavesNothing(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	qr, _, _ := m.StartPairing()
	phone, _ := phonesim.NewPhone("iPhone")
	errc := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := phone.Pair(ctx, qr)
		errc <- err
	}()
	rec.nextPairing(t)
	m.ConfirmPairing(false)
	if err := <-errc; err == nil {
		t.Fatal("phone must not get a pairing when the user rejects")
	}
	if len(m.Devices()) != 0 {
		t.Fatal("rejected device was saved")
	}
}

func TestPairingCodeIsSingleUse(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	qr, _, _ := m.StartPairing()
	phone, _ := phonesim.NewPhone("iPhone")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		phone.Pair(ctx, qr)
	}()
	rec.nextPairing(t)
	m.ConfirmPairing(true)
	rec.nextPairing(t) // done

	second, _ := phonesim.NewPhone("Second")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := second.Pair(ctx, qr); err == nil {
		t.Fatal("a used pairing code must not pair a second phone")
	}
}

func TestPairingCodeExpires(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs, func(o *Options) { o.PairingTTL = 300 * time.Millisecond })
	qr, _, _ := m.StartPairing()
	if ev := rec.nextPairing(t); ev.State != PairingExpired {
		t.Fatalf("want expired, got %+v", ev)
	}
	phone, _ := phonesim.NewPhone("Late")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := phone.Pair(ctx, qr); err == nil {
		t.Fatal("expired pairing code must not work")
	}
}

func TestUnpairStopsAndForgets(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, path := newManager(t, rs)
	_, p := pair(t, m, rec, "iPhone")
	if err := m.Unpair(p.DeviceID()); err != nil {
		t.Fatal(err)
	}
	if len(m.Devices()) != 0 {
		t.Fatal("device still listed")
	}
	st, _ := store.Load(path)
	if len(st.Devices) != 0 {
		t.Fatal("device still persisted")
	}
}

func TestControlReachesPhoneAndPingMeasuresRTT(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	phone, p := pair(t, m, rec, "iPhone")
	s, _ := runPhone(t, phone, p)
	rec.waitFor(t, "session", func() bool { return len(rec.frames) >= 1 })
	if err := m.SendControl(p.DeviceID(), proto.Control{T: "quality", MaxDim: 720, FPS: 15, Kbps: 1500}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case c := <-s.Controls():
			if c.T == "quality" && c.MaxDim == 720 {
				goto rtt
			}
		case <-deadline:
			t.Fatal("phone did not receive quality control")
		}
	}
rtt:
	rec.waitFor(t, "rtt", func() bool { return rec.status[p.DeviceID()].RTTMillis > 0 })
}

func TestIdentityPersistsAcrossRestarts(t *testing.T) {
	rs := startRelay(t, "")
	m, _, path := newManager(t, rs)
	k1 := m.PublicKey()
	m2, err := NewManager(Options{StatePath: path, Logger: quiet}, newRecorder())
	if err != nil {
		t.Fatal(err)
	}
	if m2.PublicKey() != k1 {
		t.Fatal("identity changed across restarts")
	}
}

func TestConfigureValidatesRelay(t *testing.T) {
	m, err := NewManager(Options{StatePath: filepath.Join(t.TempDir(), "s"), Logger: quiet}, newRecorder())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://x", "ws://example.com", "wss://u:p@x", ""} {
		if err := m.Configure(u, "", "PC"); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if err := m.Configure("wss://relay.example.com", "", "PC\x00"); err == nil {
		t.Error("bad PC name accepted")
	}
	if _, _, err := m.StartPairing(); err == nil {
		t.Error("pairing without configured relay must fail")
	}
}

// Review I1: a handshake that is not followed by an authenticated record
// (stale/forged HS2 on the phone side) must not be reported as streaming,
// and the viewer must force a fresh handshake.
func TestHandshakeWithoutConfirmationIsNotConnected(t *testing.T) {
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs, func(o *Options) { o.ConfirmTimeout = 300 * time.Millisecond })
	phone, p := pair(t, m, rec, "iPhone")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := phone.Stream(ctx, p, phonesim.StreamOptions{Backoff: 100 * time.Millisecond, Silent: true})
	deadline := time.Now().Add(5 * time.Second)
	for s.Sessions() < 3 && time.Now().Before(deadline) {
		rec.mu.Lock()
		st := rec.status[p.DeviceID()].State
		rec.mu.Unlock()
		if st == StateConnected {
			t.Fatal("viewer reported Connected without any authenticated record")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.Sessions() < 3 {
		t.Fatalf("viewer did not force new handshakes (sessions=%d)", s.Sessions())
	}
}
