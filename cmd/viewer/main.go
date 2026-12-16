// Command viewer is the ScreenBridge viewer for Windows (also runs on macOS
// and Linux). It needs no installation and no admin rights: it keeps its
// state in the user profile, listens on 127.0.0.1 only and opens the UI in
// the browser (Microsoft Edge app window on Windows).
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/jessehaemmerle/ios-screenshare/internal/localui"
	"github.com/jessehaemmerle/ios-screenshare/internal/store"
	"github.com/jessehaemmerle/ios-screenshare/internal/viewer"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "Fehler:", err)
		if isWindows {
			fmt.Fprintln(os.Stderr, "Enter zum Beenden …")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}
		os.Exit(1)
	}
}

func run() error {
	port := flag.Int("port", 47800, "local UI port on 127.0.0.1 (keep it stable: browser storage is per port)")
	noBrowser := flag.Bool("no-browser", false, "do not open a browser; print the URL instead")
	statePath := flag.String("state", "", "state file (default: per-user profile)")
	verbose := flag.Bool("v", false, "verbose logging")
	flag.Parse()

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if *statePath == "" {
		p, err := store.DefaultPath()
		if err != nil {
			return err
		}
		*statePath = p
	}

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return fmt.Errorf("port %d ist belegt – läuft ScreenBridge bereits? (%w)", *port, err)
	}
	ui := localui.New(ln.Addr().String(), log)
	m, err := viewer.NewManager(viewer.Options{StatePath: *statePath, Logger: log}, ui)
	if err != nil {
		return err
	}
	ui.Attach(m)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	m.Start(ctx)

	srv := &http.Server{Handler: ui, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	open := func() {
		url := ui.URL(ui.NewLoginToken())
		if *noBrowser {
			fmt.Println("Viewer öffnen (Link ist einmalig gültig):", url)
			return
		}
		if err := openBrowser(url); err != nil {
			fmt.Println("Browser konnte nicht gestartet werden. Link (einmalig gültig):", url)
		}
	}
	fmt.Println("ScreenBridge Viewer läuft auf", "http://"+ln.Addr().String())
	fmt.Println("Enter = Viewer-Fenster erneut öffnen · Strg+C = beenden")
	open()
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			open()
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	m.Wait()
	return nil
}
