// Command wirt is a small web UI for the devices of a WireGuard server.
//
//	wirt serve                                   run the web UI
//	wirt check-profiles --profiles F --data D    check a profiles file against the stored devices
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/dirnei/wirt/internal/auth"
	"github.com/dirnei/wirt/internal/devices"
	"github.com/dirnei/wirt/internal/profiles"
	"github.com/dirnei/wirt/internal/store"
	"github.com/dirnei/wirt/internal/web"
	"github.com/dirnei/wirt/internal/wg"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "serve":
		return serve(args[1:], stderr)
	case "setup-admin":
		return setupAdmin(args[1:], stdin, stdout, stderr)
	case "check-profiles":
		return checkProfiles(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  wirt serve [--fake-wg]
  wirt setup-admin [--name NAME]
  wirt check-profiles [--profiles FILE] [--data DIR]
  wirt version

serve reads its settings from the environment: WIRT_LISTEN, WIRT_PROFILES, WIRT_DATA,
WIRT_INTERFACE, WIRT_SECRET_KEY, WIRT_API_TOKEN, WIRT_COOKIE_SECURE.

setup-admin sets the password and the authenticator for logging in, also when one of them was
lost. Run it with the same WIRT_DATA and WIRT_SECRET_KEY as serve.
`)
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func checkProfiles(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-profiles", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("profiles", env("WIRT_PROFILES", "/etc/wirt/profiles.json"), "profiles file to check")
	data := fs.String("data", env("WIRT_DATA", "/data"), "Wirt's data directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := profiles.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, "check-profiles:", err)
		return 1
	}
	st, err := store.OpenExisting(*data)
	if errors.Is(err, store.ErrNoDatabase) {
		fmt.Fprintf(stdout, "profiles file is valid: %d profiles; no database in %s, no devices to check\n", len(cfg.Profiles), *data)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "check-profiles:", err)
		return 1
	}
	defer st.Close()
	var ds []store.Device
	if err := st.Read(context.Background(), func(tx *store.Tx) error { var err error; ds, err = tx.Devices(); return err }); err != nil {
		fmt.Fprintln(stderr, "check-profiles:", err)
		return 1
	}
	if problems := devices.Check(cfg, ds); len(problems) > 0 {
		fmt.Fprintln(stderr, "check-profiles:", devices.ProblemsError(problems))
		return 1
	}
	fmt.Fprintf(stdout, "profiles file is valid: %d profiles; all %d devices fit\n", len(cfg.Profiles), len(ds))
	return 0
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fake := fs.Bool("fake-wg", false, "use an in-memory WireGuard interface (local development)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := serveErr(log, *fake); err != nil {
		log.Error("wirt stopped", "err", err)
		return 1
	}
	return 0
}

func serveErr(log *slog.Logger, fake bool) error {
	listen := env("WIRT_LISTEN", "10.8.0.1:8080")
	dataDir := env("WIRT_DATA", "/data")
	cfg, err := profiles.Load(env("WIRT_PROFILES", "/etc/wirt/profiles.json"))
	if err != nil {
		return err
	}
	seal, err := devices.NewSealer(os.Getenv("WIRT_SECRET_KEY"))
	if err != nil {
		return err
	}
	iface := env("WIRT_INTERFACE", cfg.Server.Interface)

	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	var client wg.Client
	if fake {
		f := wg.NewFake(iface)
		client = f
		log.Warn("using an in-memory WireGuard interface; nothing reaches a real server")
	} else {
		c, err := wgctrl.New()
		if err != nil {
			return fmt.Errorf("opening WireGuard control: %w", err)
		}
		defer c.Close()
		client = c
	}
	svc := devices.New(st, wg.New(client, iface), cfg, seal, filepath.Join(dataDir, "peers.conf"), log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Stored devices must fit the profiles, and every device gets its peer back.
	if err := svc.Reconcile(ctx); err != nil {
		return err
	}
	a := auth.New(st, seal)
	ready, err := a.HasAdmin(ctx)
	if err != nil {
		return err
	}
	if !ready {
		log.Warn("no admin is set up, so nobody can log in; run: wirt setup-admin")
	}
	if os.Getenv("WIRT_API_TOKEN") == "" {
		log.Warn("WIRT_API_TOKEN is not set; the API answers 401 to everything")
	}

	srv, err := web.New(svc, a, web.Options{
		APIToken:     os.Getenv("WIRT_API_TOKEN"),
		SecureCookie: os.Getenv("WIRT_COOKIE_SECURE") == "true",
		Log:          log,
	})
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 16,
	}
	errc := make(chan error, 1)
	go func() { errc <- httpSrv.ListenAndServe() }()
	log.Info("wirt listening", "addr", listen, "interface", iface, "profiles", len(cfg.Profiles), "version", version)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdown)
}
