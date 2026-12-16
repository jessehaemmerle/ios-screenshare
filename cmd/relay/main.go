// Command relay runs the blind ScreenBridge relay server.
//
// It only forwards end-to-end encrypted messages between a paired iPhone and
// viewer. Run it with TLS (built-in Let's Encrypt via -autocert-domain, or
// -tls-cert/-tls-key), or as plain HTTP behind a TLS-terminating reverse
// proxy (-behind-proxy).
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/jessehaemmerle/ios-screenshare/internal/relay"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen      = flag.String("listen", "127.0.0.1:8080", "listen address")
		behindProxy = flag.Bool("behind-proxy", false, "plain HTTP behind a TLS reverse proxy; trusts X-Forwarded-For")
		acmeDomain  = flag.String("autocert-domain", "", "obtain a Let's Encrypt certificate for this domain (listens on :443 and :80)")
		acmeCache   = flag.String("autocert-cache", "/var/lib/screenbridge-relay/certs", "certificate cache directory for -autocert-domain")
		certFile    = flag.String("tls-cert", "", "TLS certificate file (PEM)")
		keyFile     = flag.String("tls-key", "", "TLS private key file (PEM)")
		maxPerIP    = flag.Int("max-conns-per-ip", 0, "concurrent connections per client IP (default 16)")
		maxRooms    = flag.Int("max-rooms", 0, "concurrently open rooms (default 256)")
		genToken    = flag.Bool("gen-token", false, "print a new random access token and exit")
	)
	flag.Parse()

	if *genToken {
		fmt.Println(generateToken())
		return nil
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	token := os.Getenv("RELAY_TOKEN")
	if token == "" {
		log.Warn("RELAY_TOKEN is not set: anyone who finds this relay can use its bandwidth (content stays end-to-end encrypted)")
	} else if len(token) < 32 {
		return errors.New("RELAY_TOKEN must be at least 32 characters; use -gen-token")
	}

	useTLS := *acmeDomain != "" || *certFile != ""
	if *acmeDomain != "" {
		*listen = ":443"
	}
	if err := checkTransport(*listen, *behindProxy, useTLS); err != nil {
		return err
	}

	handler := relay.NewServer(relay.Config{
		AccessToken:   token,
		MaxConnsPerIP: *maxPerIP,
		MaxRooms:      *maxRooms,
		TrustProxy:    *behindProxy,
		Logger:        log,
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 2)

	switch {
	case *acmeDomain != "":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(*acmeDomain),
			Cache:      autocert.DirCache(*acmeCache),
		}
		srv.TLSConfig = m.TLSConfig()
		srv.TLSConfig.MinVersion = tls.VersionTLS13
		challenge := &http.Server{
			Addr:              ":80",
			Handler:           m.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() { errc <- challenge.ListenAndServe() }()
		defer challenge.Close()
		go func() { errc <- srv.ListenAndServeTLS("", "") }()
	case *certFile != "":
		go func() { errc <- srv.ListenAndServeTLS(*certFile, *keyFile) }()
	default:
		go func() { errc <- srv.ListenAndServe() }()
	}
	log.Info("relay listening", "addr", *listen, "tls", useTLS, "behind_proxy", *behindProxy)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// checkTransport refuses to expose plain HTTP on a non-loopback interface,
// unless a TLS-terminating proxy sits in front.
func checkTransport(listen string, behindProxy, useTLS bool) error {
	if useTLS || behindProxy {
		return nil
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("bad -listen %q: %w", listen, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing plain HTTP on %q: use -autocert-domain, -tls-cert/-tls-key, or -behind-proxy", listen)
}

func generateToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
