// Command server runs the origin verifier: it checks each request's DPoP-bound access token and forwards the good ones to the relay.
// Configuration is the environment (see internal/config); nothing is read from a file and no secret exists (the verifier holds only public keys).
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/meddleware-org/relay-origin-proxy/internal/config"
	"github.com/meddleware-org/relay-origin-proxy/internal/proxy"
)

// version is set at build time (-ldflags -X main.version=...).
var version = "dev"

// main reads the configuration, builds the verifier and serves until it is told to stop.
func main() {
	// `-healthcheck` asks the running server's probe and exits 0 or 1 (the image has no shell or curl to do it).
	health := flag.Bool("healthcheck", false, "probe /healthz on the listen address and exit")
	// Parse the flags before anything else: the health check must not need the verifier's own configuration.
	flag.Parse()
	// In health-check mode the process only probes the running server and reports through its exit status.
	if *health {
		os.Exit(healthcheck(os.Getenv("LISTEN_ADDR")))
	}
	// Structured JSON logs on standard error: one line per refusal with its status and code, never a token or a header value.
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	// A configuration that would weaken the check (plain http outside development, no audience, no scope) stops the start-up with exit status 2.
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		log.Error("configuration refused", "error", err.Error())
		os.Exit(2)
	}
	// The key set is fetched from the provider on demand and cached; the provider object also remembers whether its last fetch failed (a 503, not a 401).
	keys, provider, err := proxy.NewProvider(cfg.Issuer, cfg.InternalBase, cfg.AllowInsecure, nil)
	if err != nil {
		log.Error("provider settings refused")
		os.Exit(2)
	}
	// The server: the verifier is the only handler, so every path is checked.
	srv := &http.Server{
		Addr:    cfg.Listen,
		Handler: proxy.New(cfg, keys, provider, nil, log),
		// Headers must arrive promptly; the body (a large upload) is not time-limited here, the relay and the edge bound it.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	// Stop cleanly on SIGTERM (a Pod being replaced) and give requests in flight time to finish.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	// A second goroutine waits for the signal and then lets requests in flight finish (an upload may be running).
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	// Say which version is running, which is what an operator needs first when something misbehaves.
	log.Info("listening", "addr", cfg.Listen, "version", version)
	// ErrServerClosed is the normal result of Shutdown, not a failure.
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server stopped", "error", err.Error())
		os.Exit(1)
	}
}

// healthcheck GETs /healthz on the local listen address and returns the process exit status.
func healthcheck(listen string) int {
	// The listen address may be ":8080" (all interfaces): the probe goes to the loopback address on that port.
	port := "8080"
	if i := strings.LastIndex(listen, ":"); i >= 0 && i+1 < len(listen) {
		port = listen[i+1:]
	}
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
