// Package relay implements the blind ScreenBridge relay.
//
// The relay pairs exactly one "phone" and one "viewer" WebSocket per room and
// forwards binary messages between them verbatim. All payloads are end-to-end
// encrypted by the endpoints (Noise); the relay never sees keys or plaintext
// and must not be trusted with them. Its only jobs are rendezvous, presence
// hints and bounding resource use.
package relay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Config bounds what a relay will accept. Zero values are replaced by the
// defaults from DefaultConfig.
type Config struct {
	// AccessToken, if set, must be presented as "Authorization: Bearer <token>".
	AccessToken string
	// MaxConnsPerIP limits concurrent WebSockets per client IP.
	MaxConnsPerIP int
	// MaxRooms limits concurrently open rooms.
	MaxRooms int
	// MaxMessage is the largest accepted WebSocket message in bytes.
	MaxMessage int64
	// BytesPerSec is the per-connection inbound rate limit.
	BytesPerSec int
	// IdleTimeout closes connections whose keepalive pings go unanswered.
	IdleTimeout time.Duration
	// ConnectsPerMinute limits new connections per client (IPv4 address or
	// IPv6 /64).
	ConnectsPerMinute int
	// TrustProxy uses the last X-Forwarded-For entry as client IP. Enable
	// only behind a reverse proxy that sets this header.
	TrustProxy bool
	// Logger receives operational logs. Never logs payloads, tokens or room IDs.
	Logger *slog.Logger
}

// DefaultConfig returns conservative limits for a personal relay.
func DefaultConfig() Config {
	return Config{
		MaxConnsPerIP:     16,
		MaxRooms:          64, // worst case ~50 MiB of buffers, see TestDefaultLimitsFitMemoryBudget
		ConnectsPerMinute: 60,
		MaxMessage:        66000,
		BytesPerSec:       6 << 20, // 48 Mbit/s, far above a 1080p screen stream
		IdleTimeout:       45 * time.Second,
	}
}

func (c *Config) applyDefaults() {
	d := DefaultConfig()
	if c.MaxConnsPerIP <= 0 {
		c.MaxConnsPerIP = d.MaxConnsPerIP
	}
	if c.MaxRooms <= 0 {
		c.MaxRooms = d.MaxRooms
	}
	if c.MaxMessage <= 0 {
		c.MaxMessage = d.MaxMessage
	}
	if c.BytesPerSec <= 0 {
		c.BytesPerSec = d.BytesPerSec
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = d.IdleTimeout
	}
	if c.ConnectsPerMinute <= 0 {
		c.ConnectsPerMinute = d.ConnectsPerMinute
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

const (
	rolePhone  = 0
	roleViewer = 1
	queueLen   = 4
	roomIDLen  = 32
)

type roomID [roomIDLen]byte

// tag is a short, non-reversible label for logs.
func (r roomID) tag() string {
	h := sha256.Sum256(r[:])
	return hex.EncodeToString(h[:4])
}

type outMsg struct {
	typ  websocket.MessageType
	data []byte
}

type peer struct {
	conn   *websocket.Conn
	out    chan outMsg
	done   chan struct{}
	cancel context.CancelFunc
	once   sync.Once
}

func (p *peer) stop() {
	p.once.Do(func() {
		close(p.done)
		p.cancel()
	})
}

// enqueue blocks until the message is queued or either side goes away. A
// blocked enqueue stalls the sender's read loop, which turns into TCP
// backpressure on the sender instead of unbounded relay memory.
func (p *peer) enqueue(ctx context.Context, m outMsg) bool {
	select {
	case p.out <- m:
		return true
	case <-p.done:
		return false
	case <-ctx.Done():
		return false
	}
}

type room struct {
	peers [2]*peer
}

type server struct {
	cfg   Config
	mu    sync.Mutex
	rooms map[roomID]*room
	perIP map[string]int
	rate  map[string][]time.Time // recent connect times per client bucket
	mux   *http.ServeMux
}

// NewServer returns the relay HTTP handler.
func NewServer(cfg Config) http.Handler {
	cfg.applyDefaults()
	s := &server{
		cfg:   cfg,
		rooms: make(map[roomID]*room),
		perIP: make(map[string]int),
		rate:  make(map[string][]time.Time),
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /v1/connect", s.handleConnect)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	s.mux.ServeHTTP(w, r)
}

// clientIP returns the rate-limit bucket of the client: the IPv4 address or
// the IPv6 /64 (one host usually controls a whole /64).
func (s *server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ipBucket(ip.String())
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ipBucket(host)
}

func ipBucket(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (s *server) authorized(r *http.Request) bool {
	if s.cfg.AccessToken == "" {
		return true
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	// Compare SHA-256 digests so the comparison is constant time regardless
	// of the presented token's length.
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(s.cfg.AccessToken))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func parseRoom(v string) (roomID, bool) {
	var id roomID
	if len(v) != base64.RawURLEncoding.EncodedLen(roomIDLen) {
		return id, false
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != roomIDLen {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

func parseRole(v string) (int, bool) {
	switch v {
	case "phone":
		return rolePhone, true
	case "viewer":
		return roleViewer, true
	}
	return 0, false
}

func (s *server) handleConnect(w http.ResponseWriter, r *http.Request) {
	// Our clients are native apps. Refusing browser origins stops arbitrary
	// web pages from using visitors' browsers as relay clients.
	if r.Header.Get("Origin") != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, ok := parseRoom(r.URL.Query().Get("room"))
	if !ok {
		http.Error(w, "bad room", http.StatusBadRequest)
		return
	}
	role, ok := parseRole(r.URL.Query().Get("role"))
	if !ok {
		http.Error(w, "bad role", http.StatusBadRequest)
		return
	}

	ip := s.clientIP(r)
	if !s.reserveIP(ip) {
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	defer s.releaseIP(ip)
	if !s.roomAvailable(id) {
		http.Error(w, "relay full", http.StatusServiceUnavailable)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// We already rejected any request carrying an Origin header.
		InsecureSkipVerify: false,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(s.cfg.MaxMessage)

	ctx, cancel := context.WithCancel(context.Background())
	p := &peer{conn: conn, out: make(chan outMsg, queueLen), done: make(chan struct{}), cancel: cancel}
	if !s.join(id, role, p) {
		cancel()
		conn.Close(websocket.StatusTryAgainLater, "relay full")
		return
	}
	s.cfg.Logger.Info("peer joined", "room", id.tag(), "role", r.URL.Query().Get("role"))

	go s.writeLoop(ctx, p)
	go s.keepalive(ctx, p)
	s.readLoop(ctx, id, role, p)

	s.leave(id, role, p)
	p.stop()
	s.cfg.Logger.Info("peer left", "room", id.tag(), "role", r.URL.Query().Get("role"))
}

func (s *server) reserveIP(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	recent := s.rate[ip][:0]
	for _, t := range s.rate[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= s.cfg.ConnectsPerMinute {
		s.rate[ip] = recent
		return false
	}
	s.rate[ip] = append(recent, now)
	if len(s.rate) > 4096 { // bound the table; drop idle buckets
		for k, v := range s.rate {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= time.Minute {
				delete(s.rate, k)
			}
		}
	}
	if s.perIP[ip] >= s.cfg.MaxConnsPerIP {
		return false
	}
	s.perIP[ip]++
	return true
}

func (s *server) releaseIP(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perIP[ip]--; s.perIP[ip] <= 0 {
		delete(s.perIP, ip)
	}
}

func (s *server) roomAvailable(id roomID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.rooms[id]
	return exists || len(s.rooms) < s.cfg.MaxRooms
}

func presence(present bool) outMsg {
	if present {
		return outMsg{websocket.MessageText, []byte(`{"t":"peer","present":true}`)}
	}
	return outMsg{websocket.MessageText, []byte(`{"t":"peer","present":false}`)}
}

// notify queues a presence hint without blocking; if a queue is full the
// hint is dropped (the next one or the handshake timeout recovers).
func notify(p *peer, m outMsg) {
	select {
	case p.out <- m:
	case <-p.done:
	default:
	}
}

func (s *server) join(id roomID, role int, p *peer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rm, ok := s.rooms[id]
	if !ok {
		if len(s.rooms) >= s.cfg.MaxRooms {
			return false
		}
		rm = &room{}
		s.rooms[id] = rm
	}
	if old := rm.peers[role]; old != nil {
		old.stop()
		// Close waits for the close handshake; never do that under s.mu.
		go old.conn.Close(websocket.StatusPolicyViolation, "replaced")
	}
	rm.peers[role] = p
	other := rm.peers[1-role]
	notify(p, presence(other != nil))
	if other != nil {
		notify(other, presence(true))
	}
	return true
}

func (s *server) leave(id roomID, role int, p *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rm, ok := s.rooms[id]
	if !ok || rm.peers[role] != p {
		return // already replaced
	}
	rm.peers[role] = nil
	if other := rm.peers[1-role]; other != nil {
		notify(other, presence(false))
		return
	}
	delete(s.rooms, id)
}

func (s *server) other(id roomID, role int) *peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rm, ok := s.rooms[id]; ok {
		return rm.peers[1-role]
	}
	return nil
}

func (s *server) readLoop(ctx context.Context, id roomID, role int, p *peer) {
	lim := newLimiter(s.cfg.BytesPerSec)
	for {
		typ, data, err := p.conn.Read(ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			p.conn.Close(websocket.StatusUnsupportedData, "binary only")
			return
		}
		if err := lim.wait(ctx, len(data)); err != nil {
			return
		}
		if dst := s.other(id, role); dst != nil {
			dst.enqueue(ctx, outMsg{websocket.MessageBinary, data})
		}
		// No peer: drop. Endpoints only send after a presence hint.
	}
}

func (s *server) writeLoop(ctx context.Context, p *peer) {
	defer p.stop()
	for {
		select {
		case <-p.done:
			return
		case m := <-p.out:
			wctx, cancel := context.WithTimeout(ctx, s.cfg.IdleTimeout)
			err := p.conn.Write(wctx, m.typ, m.data)
			cancel()
			if err != nil {
				p.conn.CloseNow()
				return
			}
		}
	}
}

func (s *server) keepalive(ctx context.Context, p *peer) {
	t := time.NewTicker(s.cfg.IdleTimeout / 3)
	defer t.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, s.cfg.IdleTimeout/2)
			err := p.conn.Ping(pctx)
			cancel()
			if err != nil {
				p.conn.CloseNow()
				return
			}
		}
	}
}
