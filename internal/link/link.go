// Package link is the endpoint side of a relay connection: it dials a room,
// frames envelopes and sends/receives encrypted records.
package link

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
)

// Role of an endpoint in a relay room.
const (
	RolePhone  = "phone"
	RoleViewer = "viewer"
)

// Conn is one WebSocket to the relay.
type Conn struct {
	ws  *websocket.Conn
	wmu sync.Mutex
}

// ConnectURL builds the relay endpoint URL for a room and role.
func ConnectURL(relay string, room [32]byte, role string) (string, error) {
	if err := proto.ValidateRelayURL(relay); err != nil {
		return "", err
	}
	u, err := url.Parse(relay)
	if err != nil {
		return "", err
	}
	u = u.JoinPath("v1", "connect")
	q := url.Values{}
	q.Set("room", proto.EncodeRoom(room))
	q.Set("role", role)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Dial connects to the relay. The token travels in a header, never in the URL.
func Dial(ctx context.Context, relay, token string, room [32]byte, role string) (*Conn, error) {
	u, err := ConnectURL(relay, room, role)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(dctx, u, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("relay refused connection: HTTP %d", resp.StatusCode)
		}
		return nil, err
	}
	ws.SetReadLimit(proto.MaxNoiseMessage + 64)
	return &Conn{ws: ws}, nil
}

// Close closes the connection.
func (c *Conn) Close() { c.ws.Close(websocket.StatusNormalClosure, "") }

// KeepAlive pings the relay every interval and closes the connection when a
// pong does not arrive in time, so silently dead TCP paths (network change,
// NAT timeout) are detected and the caller's Read fails. Runs until ctx ends.
func (c *Conn) KeepAlive(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, interval)
			err := c.ws.Ping(pctx)
			cancel()
			if err != nil {
				c.ws.CloseNow()
				return
			}
		}
	}
}

// Send writes one envelope: kind | payload.
func (c *Conn) Send(ctx context.Context, kind byte, payload []byte) error {
	if len(payload) > proto.MaxNoiseMessage {
		return errors.New("link: message too large")
	}
	msg := make([]byte, 0, 1+len(payload))
	msg = append(append(msg, kind), payload...)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.ws.Write(ctx, websocket.MessageBinary, msg)
}

// SendRecord chunks, encrypts and sends a record. Chunks of one record are
// written under one lock so records never interleave.
func (c *Conn) SendRecord(ctx context.Context, t *session.Transport, rec []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	for _, chunk := range proto.SplitRecord(rec) {
		ct, err := t.Seal(chunk)
		if err != nil {
			return err
		}
		if err := c.ws.Write(ctx, websocket.MessageBinary, append([]byte{proto.KindTransport}, ct...)); err != nil {
			return err
		}
	}
	return nil
}

// Incoming is either a presence hint from the relay or an envelope.
type Incoming struct {
	Presence *bool
	Kind     byte
	Payload  []byte
}

// Read returns the next presence hint or envelope.
func (c *Conn) Read(ctx context.Context) (Incoming, error) {
	for {
		typ, data, err := c.ws.Read(ctx)
		if err != nil {
			return Incoming{}, err
		}
		if typ == websocket.MessageText {
			var m struct {
				T       string `json:"t"`
				Present bool   `json:"present"`
			}
			if json.Unmarshal(data, &m) == nil && m.T == "peer" {
				p := m.Present
				return Incoming{Presence: &p}, nil
			}
			continue // unknown hints are ignored
		}
		if len(data) < 1 {
			continue
		}
		return Incoming{Kind: data[0], Payload: data[1:]}, nil
	}
}
