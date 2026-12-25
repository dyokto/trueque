// Command trueque is an OAuth 2.0 Token Exchange (RFC 8693) server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dyokto/trueque/internal/config"
	"github.com/dyokto/trueque/internal/keys"
	"github.com/dyokto/trueque/internal/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  trueque serve -config FILE   run the token exchange server
  trueque check -config FILE   check a configuration without starting
  trueque version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 is success, 1 a failure, 2 a usage error.
func run(ctx context.Context, arguments []string, stdout, stderr io.Writer) int {
	if len(arguments) == 1 && arguments[0] == "version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if len(arguments) == 0 || (arguments[0] != "serve" && arguments[0] != "check") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "configuration file")
	if err := flags.Parse(arguments[1:]); err != nil {
		return 2
	}
	if *path == "" || flags.NArg() != 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	loaded, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(stderr, "trueque:", err)
		return 1
	}
	if arguments[0] == "check" {
		fmt.Fprintln(stdout, "ok")
		return 0
	}
	if err := serve(ctx, loaded, slog.New(slog.NewJSONHandler(stderr, nil))); err != nil {
		fmt.Fprintln(stderr, "trueque:", err)
		return 1
	}
	return 0
}

func serve(ctx context.Context, loaded *config.Config, log *slog.Logger) error {
	store, err := keys.Open(ctx, loaded.Issuers, http.DefaultTransport, log)
	if err != nil {
		return err
	}
	handler, err := server.New(loaded, store, log)
	if err != nil {
		return err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", loaded.Listen)
	if err != nil {
		return err
	}
	web := &http.Server{
		Handler:           handler.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	running, cancel := context.WithCancel(ctx)
	defer cancel()
	go store.Run(running)
	failed := make(chan error, 1)
	go func() {
		if loaded.TLSCertFile != "" {
			failed <- web.ServeTLS(listener, loaded.TLSCertFile, loaded.TLSKeyFile)
			return
		}
		failed <- web.Serve(listener)
	}()
	log.Info("listening", "address", listener.Addr().String(), "issuer", loaded.Issuer, "version", version)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// ctx is done, so the drain needs its own deadline.
	drain, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	if err := web.Shutdown(drain); err != nil {
		return fmt.Errorf("shut down: %w", err)
	}
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
