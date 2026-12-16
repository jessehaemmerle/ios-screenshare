package localui

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
)

// client is one browser tab. Video and control messages use separate
// bounded queues so a slow decoder can never block status updates, and a
// slow browser never blocks the phone's stream.
type client struct {
	out     chan []byte // binary video messages
	ctl     chan []byte // JSON messages
	mu      sync.Mutex
	waitKey map[string]bool
}

func newClient() *client {
	return &client{out: make(chan []byte, sendQueue), ctl: make(chan []byte, sendQueue), waitKey: map[string]bool{}}
}

func (c *client) sendJSON(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	select {
	case c.ctl <- b:
	default: // client is hopelessly behind; it will be dropped by its writer
	}
}

func (c *client) offerVideo(msg []byte) bool {
	select {
	case c.out <- msg:
		return true
	default:
		return false
	}
}

// offerFrame queues a frame. When the queue overflows the client skips all
// frames until the next keyframe, so the decoder never sees a broken chain.
func (c *client) offerFrame(id string, f proto.VideoFrame) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.waitKey[id] && !f.Key {
		return false
	}
	if !c.offerVideo(videoMessage(id, f.Marshal())) {
		c.waitKey[id] = true
		return false
	}
	delete(c.waitKey, id)
	return true
}

func (c *client) writeLoop(ctx context.Context, conn *websocket.Conn, cancel context.CancelFunc) {
	defer cancel()
	write := func(typ websocket.MessageType, b []byte) bool {
		wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
		defer wcancel()
		return conn.Write(wctx, typ, b) == nil
	}
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-c.ctl:
			if !write(websocket.MessageText, b) {
				return
			}
		case b := <-c.out:
			if !write(websocket.MessageBinary, b) {
				return
			}
		}
	}
}
