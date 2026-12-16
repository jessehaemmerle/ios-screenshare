package viewer

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/link"
	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
	"github.com/jessehaemmerle/ios-screenshare/internal/store"
)

const (
	maxBackoff        = 30 * time.Second
	keepAliveInterval = 15 * time.Second
)

// deviceLink keeps one paired phone's relay room connected.
type deviceLink struct {
	m            *Manager
	dev          store.Device
	id           string
	relay, token string
	ctx          context.Context
	cancel       context.CancelFunc

	// sendMu orders "switch to new keys + send HS2" against control records,
	// so nothing sealed with the old keys can follow a new HS2.
	sendMu sync.Mutex

	mu        sync.Mutex
	status    Status
	conn      *link.Conn
	t         *session.Transport
	confirmed bool   // first authenticated record of this session received
	gen       uint64 // session generation, bumps on every new handshake
	pingID    uint64
	pingSent  time.Time
}

func newDeviceLink(m *Manager, d store.Device, relay, token string) *deviceLink {
	ctx, cancel := context.WithCancel(m.ctx)
	return &deviceLink{m: m, dev: d, id: proto.DeviceID(d.Room), relay: relay, token: token,
		ctx: ctx, cancel: cancel, status: Status{State: StateOffline}}
}

func (l *deviceLink) stop() { l.cancel() }

func (l *deviceLink) getStatus() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status
}

func (l *deviceLink) setStatus(f func(*Status)) {
	l.mu.Lock()
	f(&l.status)
	s := l.status
	l.mu.Unlock()
	l.m.sink.DeviceStatus(l.id, s)
}

func (l *deviceLink) run() {
	defer l.setStatus(func(s *Status) { *s = Status{State: StateOffline} })
	backoff := l.m.opts.Backoff
	for l.ctx.Err() == nil {
		conn, err := link.Dial(l.ctx, l.relay, l.token, l.dev.Room, link.RoleViewer)
		if err != nil {
			l.setStatus(func(s *Status) { *s = Status{State: StateOffline, Error: err.Error()} })
		} else {
			backoff = l.m.opts.Backoff
			l.serve(conn)
			conn.Close()
		}
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (l *deviceLink) serve(conn *link.Conn) {
	l.mu.Lock()
	l.conn, l.t = conn, nil
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.conn, l.t = nil, nil
		l.gen++
		l.mu.Unlock()
	}()
	l.setStatus(func(s *Status) { *s = Status{State: StateWaiting} })
	kctx, stopKeepAlive := context.WithCancel(l.ctx)
	defer stopKeepAlive()
	go conn.KeepAlive(kctx, keepAliveInterval)

	ra := proto.NewReassembler(proto.MaxRecord)
	for {
		in, err := conn.Read(l.ctx)
		if err != nil {
			return
		}
		switch {
		case in.Presence != nil && !*in.Presence:
			l.endSession()
		case in.Kind == proto.KindSessionHS1:
			if l.accept(conn, in.Payload) {
				ra = proto.NewReassembler(proto.MaxRecord)
			}
		case in.Kind == proto.KindTransport:
			l.mu.Lock()
			t := l.t
			l.mu.Unlock()
			if t == nil {
				continue
			}
			pt, err := t.Open(in.Payload)
			if err != nil {
				// Tampering or desync: drop the connection so both sides
				// start over with a fresh handshake.
				l.m.log.Warn("session: decrypt failed, reconnecting", "device", l.id)
				return
			}
			l.confirm()
			rec, done, err := ra.Add(pt)
			if err != nil {
				l.m.log.Warn("session: bad record, reconnecting", "device", l.id, "err", err)
				return
			}
			if done {
				l.dispatch(rec)
			}
		}
	}
}

// accept authenticates a session handshake against the pinned phone key.
func (l *deviceLink) accept(conn *link.Conn, msg1 []byte) bool {
	res, err := session.NewResponder(proto.ModeSession, l.dev.Room, l.m.identity, nil)
	if err != nil {
		return false
	}
	_, peer, err := res.ReadMessage1(msg1)
	if err != nil {
		l.m.log.Warn("session: handshake failed", "device", l.id)
		return false
	}
	if subtle.ConstantTimeCompare(peer[:], l.dev.PublicKey[:]) != 1 {
		l.m.log.Warn("session: rejected unknown phone key", "device", l.id)
		return false
	}
	m2, t, err := res.WriteMessage2(nil)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
	defer cancel()
	l.sendMu.Lock()
	err = conn.Send(ctx, proto.KindSessionHS2, m2)
	l.mu.Lock()
	l.t = t
	l.confirmed = false
	l.gen++
	gen := l.gen
	l.mu.Unlock()
	l.sendMu.Unlock()
	if err != nil {
		return false
	}
	// Not "connected" yet: only the phone's first authenticated record proves
	// it accepted our HS2 (key confirmation). Without it, start over.
	l.setStatus(func(s *Status) { *s = Status{State: StateWaiting} })
	time.AfterFunc(l.m.opts.ConfirmTimeout, func() {
		l.mu.Lock()
		stale := l.gen == gen && !l.confirmed && l.conn == conn
		l.mu.Unlock()
		if stale {
			l.m.log.Warn("session: phone did not confirm the handshake, reconnecting", "device", l.id)
			conn.Close()
		}
	})
	return true
}

// confirm marks the current session established on its first record.
func (l *deviceLink) confirm() {
	l.mu.Lock()
	if l.confirmed {
		l.mu.Unlock()
		return
	}
	l.confirmed = true
	gen := l.gen
	l.mu.Unlock()
	l.setStatus(func(s *Status) { *s = Status{State: StateConnected} })
	go l.pinger(gen)
}

func (l *deviceLink) endSession() {
	l.mu.Lock()
	l.t = nil
	l.confirmed = false
	l.gen++
	l.mu.Unlock()
	l.setStatus(func(s *Status) { *s = Status{State: StateWaiting} })
}

func (l *deviceLink) dispatch(rec []byte) {
	switch proto.RecordType(rec[0]) {
	case proto.RecVideoConfig:
		if c, err := proto.ParseVideoConfig(rec); err == nil {
			l.m.sink.VideoConfig(l.id, c)
		}
	case proto.RecVideoFrame:
		if f, err := proto.ParseVideoFrame(rec); err == nil {
			l.m.sink.VideoFrame(l.id, f)
		}
	case proto.RecControl:
		c, err := proto.ParseControl(rec)
		if err != nil {
			return
		}
		switch c.T {
		case "pong":
			l.mu.Lock()
			ok := c.ID == l.pingID && !l.pingSent.IsZero()
			rtt := time.Since(l.pingSent)
			l.mu.Unlock()
			if ok {
				// Windows' monotonic clock can tick in ~0.5 ms steps, so a fast
				// loopback RTT may read as 0; keep "measured" distinguishable
				// from "unknown" (0).
				ms := max(float64(rtt.Microseconds())/1000, 0.01)
				l.setStatus(func(s *Status) { s.RTTMillis = ms })
			}
		case "info":
			model, osv := c.Model, c.OS
			if proto.ValidateName(model) != nil {
				model = ""
			}
			if proto.ValidateName(osv) != nil {
				osv = ""
			}
			l.setStatus(func(s *Status) { s.Model, s.OS = model, osv })
		case "bye":
			l.endSession()
		}
	}
}

func (l *deviceLink) sendControl(c proto.Control) error {
	l.sendMu.Lock()
	defer l.sendMu.Unlock()
	l.mu.Lock()
	conn, t, ok := l.conn, l.t, l.confirmed
	l.mu.Unlock()
	if conn == nil || t == nil || !ok {
		return errors.New("device not connected")
	}
	rec, err := proto.MarshalControl(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(l.ctx, 5*time.Second)
	defer cancel()
	return conn.SendRecord(ctx, t, rec)
}

func (l *deviceLink) pinger(gen uint64) {
	tk := time.NewTicker(l.m.opts.PingInterval)
	defer tk.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-tk.C:
		}
		l.mu.Lock()
		if l.gen != gen {
			l.mu.Unlock()
			return
		}
		l.pingID++
		id := l.pingID
		l.pingSent = time.Now()
		l.mu.Unlock()
		if err := l.sendControl(proto.Control{T: "ping", ID: id}); err != nil {
			return
		}
	}
}
