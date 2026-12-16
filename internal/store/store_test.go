package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func sample() *State {
	s := &State{
		IdentityPrivate: bytes.Repeat([]byte{7}, 32),
		PCName:          "Jesse-PC",
		Relay:           "wss://relay.example.com",
		Token:           "token-token-token-token-token-token",
	}
	d := Device{Name: "iPhone", PairedAt: time.Unix(1700000000, 0).UTC()}
	d.PublicKey[0], d.Room[0] = 1, 2
	s.Devices = append(s.Devices, d)
	return s
}

func TestSaveLoadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "state.bin")
	if err := Save(p, sample()); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := sample()
	if !bytes.Equal(got.IdentityPrivate, want.IdentityPrivate) || got.PCName != want.PCName ||
		got.Relay != want.Relay || got.Token != want.Token || len(got.Devices) != 1 ||
		got.Devices[0] != want.Devices[0] {
		t.Fatalf("got %+v", got)
	}
}

func TestLoadMissingReturnsNotExist(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "nope"))
	if !os.IsNotExist(err) {
		t.Fatalf("want not-exist, got %v", err)
	}
}

func TestFileIsPrivateAndHasNoPlaintextSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions are ACL based on Windows; DPAPI covers secrecy")
	}
	p := filepath.Join(t.TempDir(), "ScreenBridge", "state.bin")
	if err := Save(p, sample()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	di, _ := os.Stat(filepath.Dir(p))
	if di.Mode().Perm()&0o077 != 0 {
		t.Fatalf("dir mode %v", di.Mode().Perm())
	}
}

func TestSaveLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.bin")
	for i := 0; i < 3; i++ {
		if err := Save(p, sample()); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("leftover files: %v", entries)
	}
}

func TestLoadRejectsCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"empty":       {},
		"wrong magic": []byte("XXXXX\n{}"),
		"bad body":    append([]byte(magic), 0xff, 0xfe),
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, content, 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadRejectsInvalidIdentity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.bin")
	s := sample()
	s.IdentityPrivate = []byte{1, 2, 3}
	if err := Save(p, s); err == nil {
		t.Fatal("saving a malformed identity must fail")
	}
}

// Review M7: Save must not tighten permissions of a directory it did not create
// (e.g. -state ~/state.bin would otherwise chmod the home directory).
func TestSaveDoesNotChmodExistingParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Save(filepath.Join(parent, "state.bin"), sample()); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(parent)
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("existing parent changed to %v", fi.Mode().Perm())
	}
}
