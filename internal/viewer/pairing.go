package viewer

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/link"
	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
	"github.com/jessehaemmerle/ios-screenshare/internal/store"
)

// pairingRun is one single-use pairing attempt.
type pairingRun struct {
	m            *Manager
	psk, room    [32]byte
	relay, token string
	pcName       string
	ctx          context.Context
	cancel       context.CancelFunc
	decision     chan bool
	awaiting     atomic.Bool
}

func (p *pairingRun) emit(ev PairingEvent) { p.m.sink.Pairing(ev) }

func (p *pairingRun) finish(err error) {
	switch {
	case err == nil:
	case errors.Is(p.ctx.Err(), context.DeadlineExceeded):
		p.emit(PairingEvent{State: PairingExpired})
	case errors.Is(p.ctx.Err(), context.Canceled):
		// cancelled by the user or superseded; nothing to report
	default:
		p.emit(PairingEvent{State: PairingFailed, Error: err.Error()})
	}
}

func (p *pairingRun) run() {
	defer p.cancel()
	p.finish(p.attempt())
}

func (p *pairingRun) attempt() error {
	conn, err := link.Dial(p.ctx, p.relay, p.token, p.room, link.RoleViewer)
	if err != nil {
		return err
	}
	defer conn.Close()
	go conn.KeepAlive(p.ctx, keepAliveInterval)
	p.emit(PairingEvent{State: PairingWaiting})

	for {
		in, err := conn.Read(p.ctx)
		if err != nil {
			return err
		}
		if in.Kind != proto.KindPairHS1 {
			continue
		}
		res, err := session.NewResponder(proto.ModePairing, p.room, p.m.identity, &p.psk)
		if err != nil {
			return err
		}
		// psk1: a wrong pairing secret fails right here, before any prompt.
		payload, peer, err := res.ReadMessage1(in.Payload)
		if err != nil {
			p.m.log.Warn("pairing: rejected handshake with wrong secret")
			continue
		}
		var req proto.PairingRequest
		if json.Unmarshal(payload, &req) != nil {
			p.m.log.Warn("pairing: rejected malformed request")
			continue
		}
		// From here on the code is consumed: one authenticated attempt only.
		// The name is display-only; the user verifies the fingerprint.
		return p.confirm(conn, res, peer, proto.SanitizeName(req.Name, "iPhone"))
	}
}

func (p *pairingRun) confirm(conn *link.Conn, res *session.Responder, peer [32]byte, name string) error {
	p.awaiting.Store(true)
	p.emit(PairingEvent{State: PairingConfirm, DeviceName: name, Fingerprint: session.Fingerprint(peer)})

	// Watch for the phone giving up while the user decides.
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		for {
			in, err := conn.Read(p.ctx)
			if err != nil || (in.Presence != nil && !*in.Presence) {
				return
			}
		}
	}()

	var accept bool
	select {
	case accept = <-p.decision:
	case <-gone:
		return errors.New("the iPhone cancelled pairing")
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
	p.awaiting.Store(false)
	if !accept {
		p.emit(PairingEvent{State: PairingRejected})
		return nil
	}

	room, err := randomRoom()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(proto.PairingAccept{Room: proto.EncodeRoom(room), Name: p.pcName})
	m2, _, err := res.WriteMessage2(body)
	if err != nil {
		return err
	}
	dev := store.Device{Name: name, PublicKey: peer, Room: room, PairedAt: time.Now().UTC()}
	if err := p.m.addDevice(dev); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	if err := conn.Send(wctx, proto.KindPairHS2, m2); err != nil {
		return err
	}
	p.m.sink.DevicesChanged()
	p.emit(PairingEvent{State: PairingDone, DeviceName: name, Fingerprint: session.Fingerprint(peer)})
	return nil
}
