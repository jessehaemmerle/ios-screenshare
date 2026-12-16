//go:build interop

package viewer

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/phonesim"
)

// TestInteropWithSwiftPhone pairs and streams with the Swift implementation
// (ios/ScreenBridgeKit, sbphone CLI). SB_SWIFT_PHONE is the command that
// runs sbphone, e.g. "docker run --rm --network host -v /tmp:/tmp ... sbphone".
// Run via scripts/interop.sh.
func TestInteropWithSwiftPhone(t *testing.T) {
	cmdPrefix := os.Getenv("SB_SWIFT_PHONE")
	if cmdPrefix == "" {
		t.Skip("SB_SWIFT_PHONE not set")
	}
	rs := startRelay(t, "")
	m, rec, _ := newManager(t, rs)
	dir, err := os.MkdirTemp("/tmp", "sb-interop-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	state := filepath.Join(dir, "phone.json")

	qr, _, err := m.StartPairing()
	if err != nil {
		t.Fatal(err)
	}
	pair := exec.Command("sh", "-c", fmt.Sprintf("%s pair '%s' '%s' 'Swift iPhone'", cmdPrefix, qr, state))
	stdout, _ := pair.StdoutPipe()
	pair.Stderr = os.Stderr
	if err := pair.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stdout)
	var phoneFP string
	if sc.Scan() {
		phoneFP = strings.TrimPrefix(sc.Text(), "FINGERPRINT ")
	}
	ev := rec.nextPairing(t)
	if ev.State != PairingConfirm || ev.DeviceName != "Swift iPhone" {
		t.Fatalf("unexpected %+v", ev)
	}
	if ev.Fingerprint != phoneFP {
		t.Fatalf("fingerprint mismatch: PC shows %s, iPhone shows %s", ev.Fingerprint, phoneFP)
	}
	m.ConfirmPairing(true)
	for sc.Scan() {
		t.Log("sbphone:", sc.Text())
	}
	if err := pair.Wait(); err != nil {
		t.Fatalf("swift pairing failed: %v", err)
	}

	const n = 40
	stream := exec.Command("sh", "-c", fmt.Sprintf("%s stream '%s' %d", cmdPrefix, state, n))
	stream.Stdout, stream.Stderr = os.Stdout, os.Stderr
	if err := stream.Start(); err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, "frames from Swift", func() bool { return len(rec.frames) >= n })
	rec.mu.Lock()
	for i := 0; i < n; i++ {
		want := phonesim.TestFrame(i == 0, i)
		got := rec.frames[i]
		if got.Key != want.Key || got.TimestampUS != want.TimestampUS || string(got.Data) != string(want.Data) {
			rec.mu.Unlock()
			t.Fatalf("frame %d: got %+v", i, got)
		}
	}
	if len(rec.configs) == 0 || rec.configs[0].Width != 1280 {
		rec.mu.Unlock()
		t.Fatal("missing config")
	}
	rec.mu.Unlock()
	rec.waitFor(t, "RTT via Swift pong", func() bool {
		for _, s := range rec.status {
			if s.RTTMillis > 0 && s.Model == "Linux" {
				return true
			}
		}
		return false
	})
	done := make(chan error, 1)
	go func() { done <- stream.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("swift stream: %v", err)
		}
	case <-time.After(20 * time.Second):
		stream.Process.Kill()
		t.Fatal("swift stream did not finish")
	}
}
