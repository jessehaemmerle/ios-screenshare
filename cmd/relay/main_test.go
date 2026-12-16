package main

import "testing"

func TestPlainHTTPOnlyOnLoopbackOrBehindProxy(t *testing.T) {
	cases := []struct {
		listen      string
		behindProxy bool
		tls         bool
		wantErr     bool
	}{
		{"127.0.0.1:8080", false, false, false},
		{"[::1]:8080", false, false, false},
		{"localhost:8080", false, false, false},
		{":8080", false, false, true},
		{"0.0.0.0:8080", false, false, true},
		{"203.0.113.5:8080", false, false, true},
		{":8080", true, false, false},
		{":443", false, true, false},
	}
	for _, c := range cases {
		err := checkTransport(c.listen, c.behindProxy, c.tls)
		if (err != nil) != c.wantErr {
			t.Errorf("listen=%q proxy=%v tls=%v: err=%v, wantErr=%v", c.listen, c.behindProxy, c.tls, err, c.wantErr)
		}
	}
}

func TestGenerateTokenIsRandomAndLongEnough(t *testing.T) {
	a, b := generateToken(), generateToken()
	if a == b {
		t.Fatal("tokens must differ")
	}
	if len(a) < 43 {
		t.Fatalf("token too short: %d", len(a))
	}
}
