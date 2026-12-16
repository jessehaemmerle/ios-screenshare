// Package localui serves the viewer's browser UI on 127.0.0.1 only.
//
// Defences against other web pages in the same browser and other local
// users: exact Host check (DNS rebinding), exact Origin check (CSRF and
// cross-site WebSocket hijacking), a one-time login token exchanged for a
// session secret that the page keeps in origin-scoped sessionStorage and
// presents as the first WebSocket message, and a strict CSP.
//
// No cookies: cookies are not isolated by port, so a page served from any
// other 127.0.0.1 port (e.g. by another local user) would receive them.
package localui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"rsc.io/qr"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
	"github.com/jessehaemmerle/ios-screenshare/internal/viewer"
	"github.com/jessehaemmerle/ios-screenshare/web"
)

const (
	sendQueue     = 64
	sessionTTL    = 24 * time.Hour
	authTimeout   = 5 * time.Second
	loginTokenTTL = 10 * time.Minute
	maxSessions   = 16
	keyframeEvery = 500 * time.Millisecond
)

// Controller is what the UI may ask the viewer to do.
type Controller interface {
	Devices() []viewer.DeviceInfo
	Settings() (relay string, hasToken bool, pcName string)
	PublicKey() [32]byte
	UpdateSettings(relay string, token *string, pcName string) error
	StartPairing() (string, time.Time, error)
	ConfirmPairing(accept bool) error
	CancelPairing()
	Unpair(id string) error
	SendControl(id string, c proto.Control) error
}

// Server is the loopback HTTP server and the viewer's Sink.
type Server struct {
	host, origin string
	log          *slog.Logger
	mux          *http.ServeMux

	mu         sync.Mutex
	ctl        Controller
	logins     map[[32]byte]time.Time // hashed one-time tokens → expiry
	sessions   map[[32]byte]time.Time // hashed session secrets → creation
	clients    map[*client]struct{}
	configs    map[string]proto.VideoConfig
	lastKeyReq map[string]time.Time
}

// New creates a server for the loopback address it will listen on
// ("127.0.0.1:port").
func New(addr string, log *slog.Logger) *Server {
	s := &Server{
		host: addr, origin: "http://" + addr, log: log, mux: http.NewServeMux(),
		logins: map[[32]byte]time.Time{}, sessions: map[[32]byte]time.Time{},
		clients: map[*client]struct{}{}, configs: map[string]proto.VideoConfig{},
		lastKeyReq: map[string]time.Time{},
	}
	s.mux.HandleFunc("POST /api/session", s.handleLogin)
	s.mux.HandleFunc("GET /api/ws", s.handleWS)
	s.mux.Handle("GET /", http.FileServerFS(web.Static()))
	return s
}

// Attach connects the controller (the viewer manager).
func (s *Server) Attach(c Controller) {
	s.mu.Lock()
	s.ctl = c
	s.mu.Unlock()
}

// URL returns the address to open in the browser for a login token.
func (s *Server) URL(token string) string { return s.origin + "/#t=" + token }

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// NewLoginToken mints a one-time token that a browser can exchange for a
// session cookie.
func (s *Server) NewLoginToken() string {
	t := randomToken()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.logins {
		if now.After(exp) {
			delete(s.logins, k)
		}
	}
	s.logins[hash(t)] = now.Add(loginTokenTTL)
	return t
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; "+
		"img-src 'self' data: blob:; media-src blob:; connect-src 'self' ws://"+s.host+"; "+
		"object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	// DNS-rebinding defence: only our exact loopback authority is served.
	if r.Host != s.host {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == s.origin
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	got := hash(body.Token)
	s.mu.Lock()
	ok := false
	now := time.Now()
	for k, exp := range s.logins {
		if subtle.ConstantTimeCompare(k[:], got[:]) == 1 && now.Before(exp) {
			ok = true
			delete(s.logins, k) // single use
		}
	}
	var secret string
	if ok {
		secret = randomToken()
		if len(s.sessions) >= maxSessions {
			var oldest [32]byte
			var t time.Time
			for k, c := range s.sessions {
				if t.IsZero() || c.Before(t) {
					oldest, t = k, c
				}
			}
			delete(s.sessions, oldest)
		}
		s.sessions[hash(secret)] = now
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"session": secret})
}

// expireSessionsBefore drops sessions that are older than sessionTTL at now.
func (s *Server) expireSessionsBefore(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, created := range s.sessions {
		if now.Sub(created) > sessionTTL {
			delete(s.sessions, k)
		}
	}
}

func (s *Server) validSession(secret string) bool {
	s.expireSessionsBefore(time.Now())
	got := hash(secret)
	s.mu.Lock()
	defer s.mu.Unlock()
	ok := false
	for k := range s.sessions {
		if subtle.ConstantTimeCompare(k[:], got[:]) == 1 {
			ok = true
		}
	}
	return ok
}

// authenticate waits for {"t":"auth","session":"…"} as the first message.
func (s *Server) authenticate(ctx context.Context, conn *websocket.Conn) bool {
	actx, cancel := context.WithTimeout(ctx, authTimeout)
	defer cancel()
	typ, data, err := conn.Read(actx)
	if err != nil || typ != websocket.MessageText {
		return false
	}
	var m struct {
		T       string `json:"t"`
		Session string `json:"session"`
	}
	return json.Unmarshal(data, &m) == nil && m.T == "auth" && s.validSession(m.Session)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	conn, err := websocket.Accept(w, r, nil) // library re-checks Origin vs Host
	if err != nil {
		return
	}
	conn.SetReadLimit(16 << 10)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if !s.authenticate(ctx, conn) {
		conn.Close(websocket.StatusPolicyViolation, "unauthorized")
		return
	}

	cl := newClient()
	s.mu.Lock()
	s.clients[cl] = struct{}{}
	ctl := s.ctl
	configs := make(map[string]proto.VideoConfig, len(s.configs))
	for k, v := range s.configs {
		configs[k] = v
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, cl)
		s.mu.Unlock()
	}()

	go cl.writeLoop(ctx, conn, cancel)
	s.sendSettings(cl)
	s.sendDevices(cl)
	for id, c := range configs {
		cl.offerVideo(videoMessage(id, c.Marshal()))
		s.requestKeyframe(ctl, id)
	}
	s.readLoop(ctx, conn, cl)
}

func (s *Server) controller() Controller {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctl
}

func (s *Server) sendSettings(cl *client) {
	ctl := s.controller()
	relay, hasToken, name := ctl.Settings()
	cl.sendJSON(map[string]any{"t": "settings", "relay": relay, "hasToken": hasToken, "pcName": name,
		"fingerprint": session.Fingerprint(ctl.PublicKey())})
}

func (s *Server) sendDevices(cl *client) {
	cl.sendJSON(map[string]any{"t": "devices", "devices": s.controller().Devices()})
}

func (s *Server) broadcastJSON(v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for cl := range s.clients {
		cl.sendJSON(v)
	}
}

type command struct {
	T       string         `json:"t"`
	ID      string         `json:"id"`
	Relay   string         `json:"relay"`
	Token   *string        `json:"token"`
	PCName  string         `json:"pcName"`
	Accept  bool           `json:"accept"`
	Control *proto.Control `json:"control"`
}

func (s *Server) readLoop(ctx context.Context, conn *websocket.Conn, cl *client) {
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		var c command
		if json.Unmarshal(data, &c) != nil {
			continue
		}
		if err := s.handleCommand(cl, c); err != nil {
			cl.sendJSON(map[string]any{"t": "error", "message": err.Error()})
		}
	}
}

func (s *Server) handleCommand(cl *client, c command) error {
	ctl := s.controller()
	switch c.T {
	case "configure":
		if err := ctl.UpdateSettings(c.Relay, c.Token, c.PCName); err != nil {
			return err
		}
		s.mu.Lock()
		clients := make([]*client, 0, len(s.clients))
		for k := range s.clients {
			clients = append(clients, k)
		}
		s.mu.Unlock()
		for _, k := range clients {
			s.sendSettings(k)
			s.sendDevices(k)
		}
	case "pair":
		text, expires, err := ctl.StartPairing()
		if err != nil {
			return err
		}
		code, err := qr.Encode(text, qr.M)
		if err != nil {
			return err
		}
		code.Scale = 6
		cl.sendJSON(map[string]any{"t": "pairingCode", "expires": expires.UnixMilli(),
			"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())})
	case "confirm":
		return ctl.ConfirmPairing(c.Accept)
	case "cancelPair":
		ctl.CancelPairing()
	case "unpair":
		return ctl.Unpair(c.ID)
	case "control":
		if c.Control == nil || !safeControl(*c.Control) {
			return errUnsafeControl
		}
		return ctl.SendControl(c.ID, *c.Control)
	}
	return nil
}

type uiError string

func (e uiError) Error() string { return string(e) }

const errUnsafeControl = uiError("control not allowed")

// safeControl limits what the browser may make the phone do.
func safeControl(c proto.Control) bool {
	switch c.T {
	case "keyframe":
		return true
	case "quality":
		return c.MaxDim >= 240 && c.MaxDim <= 2560 && c.FPS >= 1 && c.FPS <= 60 && c.Kbps >= 100 && c.Kbps <= 20000
	}
	return false
}

func (s *Server) requestKeyframe(ctl Controller, id string) {
	s.mu.Lock()
	if time.Since(s.lastKeyReq[id]) < keyframeEvery {
		s.mu.Unlock()
		return
	}
	s.lastKeyReq[id] = time.Now()
	s.mu.Unlock()
	go ctl.SendControl(id, proto.Control{T: "keyframe"})
}

func videoMessage(id string, rec []byte) []byte {
	b := make([]byte, 0, 1+len(id)+len(rec))
	b = append(b, byte(len(id)))
	b = append(b, id...)
	return append(b, rec...)
}

// --- viewer.Sink ---

// DeviceStatus implements viewer.Sink.
func (s *Server) DeviceStatus(id string, st viewer.Status) {
	s.broadcastJSON(map[string]any{"t": "status", "id": id, "status": st})
}

// VideoConfig implements viewer.Sink.
func (s *Server) VideoConfig(id string, c proto.VideoConfig) {
	msg := videoMessage(id, c.Marshal())
	s.mu.Lock()
	s.configs[id] = c
	for cl := range s.clients {
		cl.offerVideo(msg)
	}
	s.mu.Unlock()
}

// VideoFrame implements viewer.Sink.
func (s *Server) VideoFrame(id string, f proto.VideoFrame) {
	s.mu.Lock()
	ctl := s.ctl
	needKey := false
	for cl := range s.clients {
		if !cl.offerFrame(id, f) && !f.Key {
			needKey = true
		}
	}
	s.mu.Unlock()
	if needKey {
		s.requestKeyframe(ctl, id)
	}
}

// Pairing implements viewer.Sink.
func (s *Server) Pairing(ev viewer.PairingEvent) {
	s.broadcastJSON(map[string]any{"t": "pairing", "state": ev.State, "deviceName": ev.DeviceName,
		"fingerprint": ev.Fingerprint, "error": ev.Error})
}

// DevicesChanged implements viewer.Sink.
func (s *Server) DevicesChanged() {
	devices := s.controller().Devices()
	s.broadcastJSON(map[string]any{"t": "devices", "devices": devices})
}
