// Command metaserver is the entrypoint for the herrcht metaserver: the
// federated discovery and community catalog service for the Herrcht
// ecosystem.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/config"
	metaserverhttp "github.com/herrcht/herrcht-metaserver/internal/http"
	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

// Server timeouts guard against slowloris-style connections.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 60 * time.Second
	idleTimeout       = 120 * time.Second
	shutdownTimeout   = 15 * time.Second
)

func main() {
	logger := newLogger()

	if err := run(logger); err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// run wires configuration, storage, and the HTTP server together and
// performs a graceful shutdown on SIGINT/SIGTERM.
func run(logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	db, err := storage.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return err
	}
	defer db.Close()
	logger.Info("database_connected", "driver", db.Driver())

	// Internal-account authentication: OIDC providers prove an external
	// identity once during the callback; the session is then carried by a
	// short-lived HS256 access JWT and an opaque rotating refresh token
	// stored hashed in the database. Provider tokens are never persisted.
	accounts := storage.NewAccountRepository(db)
	authSvc, err := auth.NewService(auth.Config{
		GoogleClientID:      cfg.OIDCGoogleClientID,
		GoogleClientSecret:  cfg.OIDCGoogleClientSecret,
		DiscordClientID:     cfg.OIDCDiscordClientID,
		DiscordClientSecret: cfg.OIDCDiscordClientSecret,
		PublicBaseURL:       cfg.PublicBaseURL,
		CookieSecret:        cfg.AuthCookieSecret,
		CookieSecure:        cfg.CookieSecure,
		CookieSameSite:      cfg.CookieSameSite,
	}, accounts, accounts, logger)
	if err != nil {
		return err
	}

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           metaserverhttp.NewRouter(cfg, logger, db, authSvc),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("http_listening", "addr", cfg.HTTPAddr, "env", string(cfg.AppEnv))
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
		close(serverErr)
	}()

	select {
	case err := <-serverErr:
		if err != nil {
			return err
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutdown_signal_received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()
		return err
	}
	logger.Info("server_stopped")
	return nil
}

// newLogger builds the structured JSON logger used across the service.
func newLogger() *slog.Logger {
	level := slog.LevelInfo
	if os.Getenv("LOG_LEVEL") != "" {
		switch os.Getenv("LOG_LEVEL") {
		case "debug":
			level = slog.LevelDebug
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		}
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
}
