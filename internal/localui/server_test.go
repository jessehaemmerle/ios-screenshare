package localui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/viewer"
)

type fakeCtl struct {
	mu       sync.Mutex
	controls []proto.Control
	paired   bool
}

func (f *fakeCtl) Devices() []viewer.DeviceInfo {
	return []viewer.DeviceInfo{{ID: "abc123", Name: "iPhone", Fingerprint: "AAAA-BBBB-CCCC", Status: viewer.Status{State: viewer.StateConnected}}}
}
func (f *fakeCtl) Settings() (string, bool, string)                              { return "wss://relay.example.com", true, "PC" }
func (f *fakeCtl) PublicKey() [32]byte                                           { return [32]byte{1} }
func (f *fakeCtl) UpdateSettings(relay string, token *string, name string) error { return nil }
func (f *fakeCtl) StartPairing() (string, time.Time, error) {
	f.paired = true
	return "SB1:test", time.Now().Add(time.Minute), nil
}
func (f *fakeCtl) ConfirmPairing(bool) error { return nil }
func (f *fakeCtl) CancelPairing()            {}
func (f *fakeCtl) Unpair(string) error       { return nil }
func (f *fakeCtl) SendControl(id string, c proto.Control) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.controls = append(f.controls, c)
	return nil
}
func (f *fakeCtl) sent() []proto.Control {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]proto.Control(nil), f.controls...)
}

type env struct {
	srv    *Server
	ctl    *fakeCtl
	base   string // http://127.0.0.1:port
	origin string
}

func start(t *testing.T) *env {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(ln.Addr().String(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctl := &fakeCtl{}
	s.Attach(ctl)
	hs := &http.Server{Handler: s}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	base := "http://" + ln.Addr().String()
	return &env{srv: s, ctl: ctl, base: base, origin: base}
}

func (e *env) req(t *testing.T, method, path, host, origin, body string, cookie *http.Cookie) *http.Response {
	t.Helper()
	r, _ := http.NewRequest(method, e.base+path, strings.NewReader(body))
	if host != "" {
		r.Host = host
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func (e *env) login(t *testing.T) string {
	t.Helper()
	tok := e.srv.NewLoginToken()
	r, _ := http.NewRequest("POST", e.base+"/api/session", strings.NewReader(`{"token":"`+tok+`"}`))
	r.Header.Set("Origin", e.origin)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatal("login must not set cookies: they are shared by every 127.0.0.1 port")
	}
	var body struct {
		Session string `json:"session"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || len(body.Session) < 40 {
		t.Fatalf("no session secret in body: %v", err)
	}
	return body.Session
}

func TestForeignHostIsRejected(t *testing.T) {
	e := start(t)
	for _, host := range []string{"evil.example", "evil.example:" + strings.Split(e.base, ":")[2], "localhost:1"} {
		for _, path := range []string{"/", "/api/session", "/api/ws", "/app.js"} {
			if resp := e.req(t, "GET", path, host, "", "", nil); resp.StatusCode != http.StatusForbidden {
				t.Errorf("host %q path %s: status %d", host, path, resp.StatusCode)
			}
		}
	}
}

func TestIndexHasStrictSecurityHeaders(t *testing.T) {
	e := start(t)
	resp := e.req(t, "GET", "/", "", "", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing framing/sniffing headers")
	}
}

func TestLoginTokenIsSingleUseAndOriginChecked(t *testing.T) {
	e := start(t)
	tok := e.srv.NewLoginToken()
	if r := e.req(t, "POST", "/api/session", "", "https://evil.example", `{"token":"`+tok+`"}`, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", r.StatusCode)
	}
	if r := e.req(t, "POST", "/api/session", "", "", `{"token":"`+tok+`"}`, nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("missing origin: %d", r.StatusCode)
	}
	if r := e.req(t, "POST", "/api/session", "", e.origin, `{"token":"wrong"}`, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	if r := e.req(t, "POST", "/api/session", "", e.origin, `{"token":"`+tok+`"}`, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("good token: %d", r.StatusCode)
	}
	if r := e.req(t, "POST", "/api/session", "", e.origin, `{"token":"`+tok+`"}`, nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused token: %d", r.StatusCode)
	}
}

// dialWS opens the UI WebSocket and, if session is non-empty, authenticates
// with it as the first message.
func (e *env) dialWS(t *testing.T, origin string, session string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.base, "http")+"/api/ws", &websocket.DialOptions{HTTPHeader: h})
	if c != nil {
		c.SetReadLimit(4 << 20)
		t.Cleanup(func() { c.CloseNow() })
		if session != "" {
			send(t, c, map[string]any{"t": "auth", "session": session})
		}
	}
	return c, resp, err
}

// expectClosed asserts the server sends nothing and closes the socket.
func expectClosed(t *testing.T, c *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	typ, b, err := c.Read(ctx)
	if err == nil {
		t.Fatalf("unauthenticated socket received %v %q", typ, b)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unauthenticated socket was not closed")
	}
}

func TestWebSocketRequiresSessionSecretAndOrigin(t *testing.T) {
	e := start(t)
	sess := e.login(t)
	if _, resp, err := e.dialWS(t, "https://evil.example", sess); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign origin: %v", resp)
	}
	c, _, err := e.dialWS(t, e.origin, "")
	if err != nil {
		t.Fatal(err)
	}
	send(t, c, map[string]any{"t": "pair"}) // commands before auth are not executed
	expectClosed(t, c)
	if e.ctl.paired {
		t.Fatal("command executed before authentication")
	}
	c, _, _ = e.dialWS(t, e.origin, "forged-forged-forged-forged-forged-forged-forg")
	expectClosed(t, c)
	c, _, err = e.dialWS(t, e.origin, sess)
	if err != nil {
		t.Fatal(err)
	}
	readJSON(t, c, "settings")
}

// A page on any other 127.0.0.1 port is same-site and would receive cookies;
// the credential must therefore never be ambient (review finding C1).
func TestOtherLoopbackPortGetsNoCredential(t *testing.T) {
	e := start(t)
	tok := e.srv.NewLoginToken()
	r := e.req(t, "POST", "/api/session", "", e.origin, `{"token":"`+tok+`"}`, nil)
	if len(r.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("Set-Cookie must not be used")
	}
}

func TestSessionsExpire(t *testing.T) {
	e := start(t)
	sess := e.login(t)
	e.srv.expireSessionsBefore(time.Now().Add(sessionTTL + time.Minute))
	c, _, err := e.dialWS(t, e.origin, sess)
	if err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
}

func readJSON(t *testing.T, c *websocket.Conn, want string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		typ, b, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for %q: %v", want, err)
		}
		if typ != websocket.MessageText {
			continue
		}
		var m map[string]any
		json.Unmarshal(b, &m)
		if m["t"] == want {
			return m
		}
	}
}

func readBinary(t *testing.T, c *websocket.Conn) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		typ, b, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if typ == websocket.MessageBinary {
			return b
		}
	}
}

func send(t *testing.T, c *websocket.Conn, v any) {
	b, _ := json.Marshal(v)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserGetsStateAndVideo(t *testing.T) {
	e := start(t)
	c, _, err := e.dialWS(t, e.origin, e.login(t))
	if err != nil {
		t.Fatal(err)
	}
	if m := readJSON(t, c, "settings"); m["relay"] != "wss://relay.example.com" || m["hasToken"] != true {
		t.Fatalf("settings %+v", m)
	}
	if m := readJSON(t, c, "devices"); len(m["devices"].([]any)) != 1 {
		t.Fatalf("devices %+v", m)
	}

	cfg := proto.VideoConfig{Codec: proto.CodecH264, Width: 10, Height: 20, AVCC: []byte{1, 2, 3}}
	e.srv.VideoConfig("abc123", cfg)
	b := readBinary(t, c)
	if int(b[0]) != len("abc123") || string(b[1:7]) != "abc123" || !bytes.Equal(b[7:], cfg.Marshal()) {
		t.Fatalf("config message %x", b)
	}
	f := proto.VideoFrame{Key: true, Orientation: 1, TimestampUS: 5, Data: []byte{9}}
	e.srv.VideoFrame("abc123", f)
	if b := readBinary(t, c); !bytes.Equal(b[7:], f.Marshal()) {
		t.Fatalf("frame message %x", b)
	}
}

func TestLateBrowserGetsCachedConfigAndKeyframeRequest(t *testing.T) {
	e := start(t)
	cfg := proto.VideoConfig{Codec: proto.CodecH264, Width: 10, Height: 20, AVCC: []byte{1}}
	e.srv.VideoConfig("abc123", cfg)
	c, _, err := e.dialWS(t, e.origin, e.login(t))
	if err != nil {
		t.Fatal(err)
	}
	if b := readBinary(t, c); !bytes.Equal(b[7:], cfg.Marshal()) {
		t.Fatal("late browser did not get the cached config")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, ctl := range e.ctl.sent() {
			if ctl.T == "keyframe" {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no keyframe requested for the new browser")
}

func TestBrowserMayOnlySendSafeControls(t *testing.T) {
	e := start(t)
	c, _, err := e.dialWS(t, e.origin, e.login(t))
	if err != nil {
		t.Fatal(err)
	}
	readJSON(t, c, "devices")
	send(t, c, map[string]any{"t": "control", "id": "abc123", "control": map[string]any{"t": "ping", "id": 1}})
	send(t, c, map[string]any{"t": "control", "id": "abc123", "control": map[string]any{"t": "quality", "maxDim": 99999, "fps": 30, "kbps": 3000}})
	send(t, c, map[string]any{"t": "control", "id": "abc123", "control": map[string]any{"t": "quality", "maxDim": 720, "fps": 15, "kbps": 1500}})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, ctl := range e.ctl.sent() {
			if ctl.T == "ping" || ctl.MaxDim == 99999 {
				t.Fatalf("unsafe control forwarded: %+v", ctl)
			}
			if ctl.T == "quality" && ctl.MaxDim == 720 {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("valid quality control was not forwarded")
}

func TestPairingSendsQRCodeImage(t *testing.T) {
	e := start(t)
	c, _, err := e.dialWS(t, e.origin, e.login(t))
	if err != nil {
		t.Fatal(err)
	}
	readJSON(t, c, "devices")
	send(t, c, map[string]any{"t": "pair"})
	m := readJSON(t, c, "pairingCode")
	if !strings.HasPrefix(m["qr"].(string), "data:image/png;base64,") {
		t.Fatalf("bad qr %v", m["qr"])
	}
}

func TestSlowBrowserDropsUntilNextKeyframe(t *testing.T) {
	cl := newClient()
	for i := 0; i < sendQueue+10; i++ {
		cl.offerFrame("d", proto.VideoFrame{Key: i == 0, Orientation: 1, Data: []byte{1}})
	}
	if !cl.waitKey["d"] {
		t.Fatal("overflow must switch the client to wait-for-keyframe")
	}
	if cl.offerFrame("d", proto.VideoFrame{Orientation: 1, Data: []byte{1}}) {
		t.Fatal("non-key frame accepted while waiting for a keyframe")
	}
	// Drain the queue, then a keyframe is accepted again.
	for len(cl.out) > 0 {
		<-cl.out
	}
	if !cl.offerFrame("d", proto.VideoFrame{Key: true, Orientation: 1, Data: []byte{1}}) || cl.waitKey["d"] {
		t.Fatal("keyframe must resume the stream")
	}
}
