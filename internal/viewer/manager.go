// Package viewer is the PC side of ScreenBridge: it owns the identity key,
// pairs phones, keeps one relay link per paired phone, authenticates
// sessions against pinned keys and hands decrypted video to a Sink.
package viewer

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/proto"
	"github.com/jessehaemmerle/ios-screenshare/internal/session"
	"github.com/jessehaemmerle/ios-screenshare/internal/store"
)

// Options configures a Manager.
type Options struct {
	StatePath    string
	Logger       *slog.Logger
	Backoff      time.Duration // initial reconnect delay (default 1s, max 30s)
	PairingTTL   time.Duration // validity of a pairing QR code (default 5m)
	PingInterval time.Duration // session keepalive/RTT probe (default 2s)
	// ConfirmTimeout: a session counts as established only once the phone's
	// first authenticated record arrives within this time (default 5s).
	ConfirmTimeout time.Duration
}

// Device states reported in Status.State.
const (
	StateOffline   = "offline"   // relay unreachable
	StateWaiting   = "waiting"   // connected to relay, phone not broadcasting
	StateConnected = "connected" // authenticated session with the phone
)

// Status describes one device link.
type Status struct {
	State     string  `json:"state"`
	RTTMillis float64 `json:"rttMs,omitempty"`
	Model     string  `json:"model,omitempty"`
	OS        string  `json:"os,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// DeviceInfo is a paired device as shown in the UI.
type DeviceInfo struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	PairedAt    time.Time `json:"pairedAt"`
	Status      Status    `json:"status"`
}

// PairingState is the phase of a pairing attempt.
type PairingState string

const (
	PairingWaiting  PairingState = "waiting"
	PairingConfirm  PairingState = "confirm"
	PairingDone     PairingState = "done"
	PairingRejected PairingState = "rejected"
	PairingExpired  PairingState = "expired"
	PairingFailed   PairingState = "failed"
)

// PairingEvent reports pairing progress.
type PairingEvent struct {
	State       PairingState `json:"state"`
	DeviceName  string       `json:"deviceName,omitempty"`
	Fingerprint string       `json:"fingerprint,omitempty"`
	Error       string       `json:"error,omitempty"`
}

// Sink receives everything the UI needs. Calls may come from many
// goroutines and must not block for long.
type Sink interface {
	DeviceStatus(id string, s Status)
	VideoConfig(id string, c proto.VideoConfig)
	VideoFrame(id string, f proto.VideoFrame)
	Pairing(ev PairingEvent)
	DevicesChanged()
}

// Manager coordinates identity, pairings and device links.
type Manager struct {
	opts     Options
	sink     Sink
	log      *slog.Logger
	identity session.Keypair

	mu      sync.Mutex
	state   *store.State
	ctx     context.Context
	links   map[string]*deviceLink
	pairing *pairingRun
	wg      sync.WaitGroup
}

// NewManager loads (or creates) the viewer identity.
func NewManager(opts Options, sink Sink) (*Manager, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Backoff <= 0 {
		opts.Backoff = time.Second
	}
	if opts.PairingTTL <= 0 {
		opts.PairingTTL = 5 * time.Minute
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = 2 * time.Second
	}
	if opts.ConfirmTimeout <= 0 {
		opts.ConfirmTimeout = 5 * time.Second
	}
	st, err := store.Load(opts.StatePath)
	if os.IsNotExist(err) {
		kp, kerr := session.GenerateKeypair()
		if kerr != nil {
			return nil, kerr
		}
		st = &store.State{IdentityPrivate: kp.Private, PCName: defaultPCName()}
		err = store.Save(opts.StatePath, st)
	}
	if err != nil {
		return nil, err
	}
	kp, err := session.KeypairFromPrivate(st.IdentityPrivate)
	if err != nil {
		return nil, err
	}
	return &Manager{opts: opts, sink: sink, log: opts.Logger, identity: kp, state: st, links: map[string]*deviceLink{}}, nil
}

func defaultPCName() string {
	h, err := os.Hostname()
	if err != nil || proto.ValidateName(h) != nil {
		return "Windows-PC"
	}
	return h
}

// PublicKey is the viewer's static public key.
func (m *Manager) PublicKey() [32]byte {
	var k [32]byte
	copy(k[:], m.identity.Public)
	return k
}

// Settings returns the relay configuration (token is masked).
func (m *Manager) Settings() (relay string, hasToken bool, pcName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.Relay, m.state.Token != "", m.state.PCName
}

// Configure sets the relay, access token and PC name and restarts links.
func (m *Manager) Configure(relay, token, pcName string) error {
	if err := proto.ValidateRelayURL(relay); err != nil {
		return err
	}
	if len(token) > 256 || strings.ContainsFunc(token, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return errors.New("invalid access token")
	}
	if err := proto.ValidateName(pcName); err != nil {
		return err
	}
	m.mu.Lock()
	next := *m.state
	next.Relay, next.Token, next.PCName = relay, token, pcName
	if err := store.Save(m.opts.StatePath, &next); err != nil {
		m.mu.Unlock()
		return err
	}
	m.state = &next
	started := m.ctx != nil
	m.mu.Unlock()
	if started {
		m.restartLinks()
	}
	return nil
}

// UpdateSettings is Configure where a nil token keeps the stored one.
func (m *Manager) UpdateSettings(relay string, token *string, pcName string) error {
	if token == nil {
		m.mu.Lock()
		t := m.state.Token
		m.mu.Unlock()
		token = &t
	}
	return m.Configure(relay, *token, pcName)
}

// Start connects all paired devices. Links stop when ctx ends.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	m.restartLinks()
}

// Wait blocks until all goroutines have finished after ctx ended.
func (m *Manager) Wait() { m.wg.Wait() }

func (m *Manager) restartLinks() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, l := range m.links {
		l.stop()
		delete(m.links, id)
	}
	if m.state.Relay == "" {
		return
	}
	for _, d := range m.state.Devices {
		m.startLinkLocked(d)
	}
}

func (m *Manager) startLinkLocked(d store.Device) {
	if m.ctx == nil || m.state.Relay == "" {
		return
	}
	id := proto.DeviceID(d.Room)
	if old, ok := m.links[id]; ok {
		old.stop()
	}
	l := newDeviceLink(m, d, m.state.Relay, m.state.Token)
	m.links[id] = l
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		l.run()
	}()
}

// StartDevice (re)connects one device.
func (m *Manager) StartDevice(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.state.Devices {
		if proto.DeviceID(d.Room) == id {
			m.startLinkLocked(d)
		}
	}
}

// StopDevice disconnects one device without forgetting it.
func (m *Manager) StopDevice(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.links[id]; ok {
		l.stop()
		delete(m.links, id)
	}
}

// Devices lists paired devices with their live status.
func (m *Manager) Devices() []DeviceInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]DeviceInfo, 0, len(m.state.Devices))
	for _, d := range m.state.Devices {
		id := proto.DeviceID(d.Room)
		st := Status{State: StateOffline}
		if l, ok := m.links[id]; ok {
			st = l.getStatus()
		}
		out = append(out, DeviceInfo{ID: id, Name: d.Name, Fingerprint: session.Fingerprint(d.PublicKey), PairedAt: d.PairedAt, Status: st})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PairedAt.Before(out[j].PairedAt) })
	return out
}

// Unpair forgets a device; its key is no longer accepted.
func (m *Manager) Unpair(id string) error {
	m.mu.Lock()
	next := *m.state
	next.Devices = nil
	found := false
	for _, d := range m.state.Devices {
		if proto.DeviceID(d.Room) == id {
			found = true
			continue
		}
		next.Devices = append(next.Devices, d)
	}
	if !found {
		m.mu.Unlock()
		return errors.New("unknown device")
	}
	if err := store.Save(m.opts.StatePath, &next); err != nil {
		m.mu.Unlock()
		return err
	}
	m.state = &next
	if l, ok := m.links[id]; ok {
		l.stop()
		delete(m.links, id)
	}
	m.mu.Unlock()
	m.sink.DevicesChanged()
	return nil
}

// SendControl sends a control message to a connected device.
func (m *Manager) SendControl(id string, c proto.Control) error {
	m.mu.Lock()
	l, ok := m.links[id]
	m.mu.Unlock()
	if !ok {
		return errors.New("device not connected")
	}
	return l.sendControl(c)
}

// addDevice persists a newly paired device and connects it.
func (m *Manager) addDevice(d store.Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := *m.state
	next.Devices = nil
	for _, old := range m.state.Devices {
		if old.PublicKey != d.PublicKey { // re-pairing replaces the old entry
			next.Devices = append(next.Devices, old)
		} else if l, ok := m.links[proto.DeviceID(old.Room)]; ok {
			l.stop()
			delete(m.links, proto.DeviceID(old.Room))
		}
	}
	next.Devices = append(next.Devices, d)
	if err := store.Save(m.opts.StatePath, &next); err != nil {
		return err
	}
	m.state = &next
	m.startLinkLocked(d)
	return nil
}

func randomRoom() ([32]byte, error) {
	var r [32]byte
	_, err := rand.Read(r[:])
	return r, err
}

// StartPairing begins a pairing attempt and returns the QR payload. Any
// earlier attempt is cancelled.
func (m *Manager) StartPairing() (string, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Relay == "" {
		return "", time.Time{}, errors.New("configure the relay first")
	}
	if m.ctx == nil {
		return "", time.Time{}, errors.New("manager not started")
	}
	if m.pairing != nil {
		m.pairing.cancel()
	}
	var psk [32]byte
	if _, err := rand.Read(psk[:]); err != nil {
		return "", time.Time{}, err
	}
	pp := proto.PairingPayload{Relay: m.state.Relay, Token: m.state.Token, Name: m.state.PCName, PCKey: m.PublicKey(), PSK: psk}
	qr, err := pp.Encode()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("cannot build pairing code: %w", err)
	}
	expires := time.Now().Add(m.opts.PairingTTL)
	ctx, cancel := context.WithDeadline(m.ctx, expires)
	pr := &pairingRun{m: m, psk: psk, room: proto.PairingRoom(psk), relay: m.state.Relay, token: m.state.Token,
		pcName: m.state.PCName, ctx: ctx, cancel: cancel, decision: make(chan bool, 1)}
	m.pairing = pr
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		pr.run()
		m.mu.Lock()
		if m.pairing == pr {
			m.pairing = nil
		}
		m.mu.Unlock()
	}()
	return qr, expires, nil
}

// ConfirmPairing answers the pending confirmation prompt.
func (m *Manager) ConfirmPairing(accept bool) error {
	m.mu.Lock()
	pr := m.pairing
	m.mu.Unlock()
	if pr == nil || !pr.awaiting.Load() {
		return errors.New("no pairing awaiting confirmation")
	}
	select {
	case pr.decision <- accept:
		return nil
	default:
		return errors.New("already answered")
	}
}

// CancelPairing aborts a running pairing attempt.
func (m *Manager) CancelPairing() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pairing != nil {
		m.pairing.cancel()
	}
}
