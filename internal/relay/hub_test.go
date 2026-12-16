package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func newRoomID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func testConfig() Config {
	return Config{
		AccessToken:   "s3cret-token",
		MaxConnsPerIP: 8,
		MaxRooms:      16,
		MaxMessage:    66000,
		BytesPerSec:   64 << 20,
		IdleTimeout:   5 * time.Second,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

type client struct {
	t *testing.T
	c *websocket.Conn
}

func dial(t *testing.T, srv *httptest.Server, room, role, token string) (*client, *http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/connect?room=" + room + "&role=" + role
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	c, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		return nil, resp, err
	}
	c.SetReadLimit(1 << 20)
	cl := &client{t: t, c: c}
	t.Cleanup(func() { c.CloseNow() })
	return cl, resp, nil
}

func mustDial(t *testing.T, srv *httptest.Server, room, role string) *client {
	t.Helper()
	c, resp, err := dial(t, srv, room, role, "s3cret-token")
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("dial %s: %v (status %d)", role, err, status)
	}
	return c
}

func (c *client) read() (websocket.MessageType, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.c.Read(ctx)
}

// readBinary skips presence notifications and returns the next binary message.
func (c *client) readBinary() []byte {
	c.t.Helper()
	for {
		typ, b, err := c.read()
		if err != nil {
			c.t.Fatalf("read: %v", err)
		}
		if typ == websocket.MessageBinary {
			return b
		}
	}
}

func (c *client) readPresence() bool {
	c.t.Helper()
	for {
		typ, b, err := c.read()
		if err != nil {
			c.t.Fatalf("read: %v", err)
		}
		if typ != websocket.MessageText {
			continue
		}
		var m struct {
			T       string `json:"t"`
			Present bool   `json:"present"`
		}
		if err := json.Unmarshal(b, &m); err != nil || m.T != "peer" {
			c.t.Fatalf("unexpected text message %q", b)
		}
		return m.Present
	}
}

func (c *client) write(b []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.c.Write(ctx, websocket.MessageBinary, b)
}

func startServer(t *testing.T, cfg Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(NewServer(cfg))
	t.Cleanup(srv.Close)
	return srv
}

func TestForwardsBinaryBetweenPhoneAndViewer(t *testing.T) {
	srv := startServer(t, testConfig())
	room := newRoomID(t)
	phone := mustDial(t, srv, room, "phone")
	if phone.readPresence() {
		t.Fatal("phone: expected peer absent initially")
	}
	viewer := mustDial(t, srv, room, "viewer")
	if !viewer.readPresence() {
		t.Fatal("viewer: expected phone present")
	}
	if !phone.readPresence() {
		t.Fatal("phone: expected viewer present after join")
	}

	payload := make([]byte, 65000)
	rand.Read(payload)
	if err := phone.write(payload); err != nil {
		t.Fatal(err)
	}
	if got := viewer.readBinary(); !bytes.Equal(got, payload) {
		t.Fatal("viewer received different bytes")
	}
	if err := viewer.write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if got := phone.readBinary(); !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("phone got %v", got)
	}
}

func TestPresenceFalseWhenPeerLeaves(t *testing.T) {
	srv := startServer(t, testConfig())
	room := newRoomID(t)
	phone := mustDial(t, srv, room, "phone")
	phone.readPresence()
	viewer := mustDial(t, srv, room, "viewer")
	viewer.readPresence()
	if !phone.readPresence() {
		t.Fatal("expected present")
	}
	viewer.c.Close(websocket.StatusNormalClosure, "")
	if phone.readPresence() {
		t.Fatal("expected absent after viewer left")
	}
}

func TestRoomsAreIsolated(t *testing.T) {
	srv := startServer(t, testConfig())
	phone := mustDial(t, srv, newRoomID(t), "phone")
	phone.readPresence()
	viewer := mustDial(t, srv, newRoomID(t), "viewer")
	if viewer.readPresence() {
		t.Fatal("viewer in another room must not see the phone")
	}
}

func TestRejectsMissingOrWrongToken(t *testing.T) {
	srv := startServer(t, testConfig())
	for _, tok := range []string{"", "wrong"} {
		_, resp, err := dial(t, srv, newRoomID(t), "phone", tok)
		if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: want 401, got err=%v resp=%v", tok, err, resp)
		}
	}
}

func TestNoTokenConfiguredAllowsAccess(t *testing.T) {
	cfg := testConfig()
	cfg.AccessToken = ""
	srv := startServer(t, cfg)
	if _, _, err := dial(t, srv, newRoomID(t), "phone", ""); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsBadRoomOrRole(t *testing.T) {
	srv := startServer(t, testConfig())
	cases := []struct{ room, role string }{
		{"short", "phone"},
		{newRoomID(t) + "AA", "phone"},
		{strings.Repeat("!", 43), "phone"},
		{newRoomID(t), "admin"},
		{newRoomID(t), ""},
	}
	for _, c := range cases {
		_, resp, err := dial(t, srv, c.room, c.role, "s3cret-token")
		if err == nil || resp == nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("room=%q role=%q: want 400, got err=%v resp=%v", c.room, c.role, err, resp)
		}
	}
}

func TestRejectsBrowserOrigin(t *testing.T) {
	srv := startServer(t, testConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h := http.Header{}
	h.Set("Authorization", "Bearer s3cret-token")
	h.Set("Origin", "https://evil.example")
	u := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/connect?room=" + newRoomID(t) + "&role=phone"
	_, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPHeader: h})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403 for browser origin, got err=%v resp=%v", err, resp)
	}
}

func TestOversizedMessageClosesConnection(t *testing.T) {
	srv := startServer(t, testConfig())
	room := newRoomID(t)
	phone := mustDial(t, srv, room, "phone")
	phone.readPresence()
	viewer := mustDial(t, srv, room, "viewer")
	viewer.readPresence()
	phone.readPresence()

	_ = phone.write(make([]byte, 66001))
	for {
		_, _, err := phone.read()
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusMessageTooBig {
				t.Fatalf("want StatusMessageTooBig, got %v", err)
			}
			break
		}
	}
	if viewer.readPresence() {
		t.Fatal("viewer should see the phone leave")
	}
}

func TestSameRoleReplacesOldConnection(t *testing.T) {
	srv := startServer(t, testConfig())
	room := newRoomID(t)
	old := mustDial(t, srv, room, "phone")
	old.readPresence()
	viewer := mustDial(t, srv, room, "viewer")
	viewer.readPresence()
	old.readPresence()

	fresh := mustDial(t, srv, room, "phone")
	if !fresh.readPresence() {
		t.Fatal("new phone should see the viewer")
	}
	for {
		_, _, err := old.read()
		if err != nil {
			break
		}
	}
	// The viewer is told the phone is present again so it expects a new handshake.
	if !viewer.readPresence() {
		t.Fatal("viewer should get presence=true for the replacement phone")
	}
	if err := fresh.write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if got := viewer.readBinary(); string(got) != "hi" {
		t.Fatalf("got %q", got)
	}
}

func TestPerIPConnectionLimit(t *testing.T) {
	cfg := testConfig()
	cfg.MaxConnsPerIP = 2
	srv := startServer(t, cfg)
	mustDial(t, srv, newRoomID(t), "phone")
	mustDial(t, srv, newRoomID(t), "phone")
	_, resp, err := dial(t, srv, newRoomID(t), "phone", "s3cret-token")
	if err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("want 429, got err=%v resp=%v", err, resp)
	}
}

func TestMaxRoomsLimit(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRooms = 1
	srv := startServer(t, cfg)
	first := mustDial(t, srv, newRoomID(t), "phone")
	first.readPresence() // presence is sent from join: the room now exists
	_, resp, err := dial(t, srv, newRoomID(t), "phone", "s3cret-token")
	if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got err=%v resp=%v", err, resp)
	}
}

// A viewer that never reads must not make the relay buffer without bound:
// the phone's writes have to stall (TCP backpressure) instead.
func TestSlowViewerBackpressuresSender(t *testing.T) {
	srv := startServer(t, testConfig())
	room := newRoomID(t)
	phone := mustDial(t, srv, room, "phone")
	phone.readPresence()
	viewer := mustDial(t, srv, room, "viewer")
	viewer.readPresence()
	phone.readPresence()

	// The viewer stops reading entirely. Keep the phone's reader draining in the
	// background so only the forward path can stall.
	go func() {
		for {
			if _, _, err := phone.c.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	msg := make([]byte, 60000)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sent := 0
	var err error
	for ; sent < 2000; sent++ { // 2000 * 60 kB = 120 MB if nothing stalled
		if err = phone.c.Write(ctx, websocket.MessageBinary, msg); err != nil {
			break
		}
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the sender to stall, sent %d messages, err=%v", sent, err)
	}
	if sent > 400 { // queue (8) + socket buffers; far below 2000
		t.Fatalf("relay buffered too much: %d messages accepted", sent)
	}
}

func TestHealthz(t *testing.T) {
	srv := startServer(t, testConfig())
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// Review I2: the worst case (every room full, every peer with a full queue,
// one message in flight and one being read) must fit far below the
// container's 256 MiB limit (deploy/docker-compose.yml).
func TestDefaultLimitsFitMemoryBudget(t *testing.T) {
	d := DefaultConfig()
	worst := int64(d.MaxRooms) * 2 * int64(queueLen+2) * d.MaxMessage
	if worst > 128<<20 {
		t.Fatalf("worst-case buffering %d MiB exceeds 128 MiB", worst>>20)
	}
}

func TestIPv6ClientsAreBucketedBy64(t *testing.T) {
	a, b := ipBucket("2001:db8:1:2::1"), ipBucket("2001:db8:1:2:ffff:ffff:ffff:ffff")
	if a != b {
		t.Fatalf("same /64 must share a bucket: %s vs %s", a, b)
	}
	if ipBucket("2001:db8:1:3::1") == a {
		t.Fatal("different /64 must not share a bucket")
	}
	if ipBucket("192.0.2.7") != "192.0.2.7" {
		t.Fatal("IPv4 is bucketed per address")
	}
}

func TestConnectRateLimit(t *testing.T) {
	cfg := testConfig()
	cfg.ConnectsPerMinute = 3
	srv := startServer(t, cfg)
	for i := 0; i < 3; i++ {
		c := mustDial(t, srv, newRoomID(t), "phone")
		c.c.Close(websocket.StatusNormalClosure, "")
	}
	_, resp, err := dial(t, srv, newRoomID(t), "phone", "s3cret-token")
	if err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("want 429 after exceeding the connect rate, got err=%v resp=%v", err, resp)
	}
}
