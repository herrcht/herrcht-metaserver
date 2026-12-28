// Command metaserver is the entrypoint for the herrcht metaserver: the
// federated discovery and community catalog service for the Herrcht
// ecosystem.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/config"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
	metaserverhttp "github.com/herrcht/herrcht-metaserver/internal/http"
	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

// roleUserCode is the built-in baseline role assigned to every account.
const roleUserCode = "USER"

// Server timeouts guard against slowloris-style connections.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 60 * time.Second
	idleTimeout       = 120 * time.Second
	shutdownTimeout   = 15 * time.Second
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		if err := runAdminCLI(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	logger := newLogger()

	if err := run(logger); err != nil {
		logger.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// adminCommandOptions is the parsed shape of `metaserver admin`.
type adminCommandOptions struct {
	userID int64
	revoke bool
}

// runAdminCLI executes the administrative account command against the
// configured database. It does not start the HTTP server.
func runAdminCLI(args []string, stdout io.Writer) error {
	opts, err := parseAdminArgs(args)
	if err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	db, err := storage.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return err
	}
	defer db.Close()
	return applyAdminRole(ctx, db, opts, stdout)
}

// parseAdminArgs parses `metaserver admin [--revoke] <account-id>` in any
// flag/identifier order, validating the numeric account identifier.
func parseAdminArgs(args []string) (adminCommandOptions, error) {
	var opts adminCommandOptions
	var rawID string
	for _, arg := range args {
		switch arg {
		case "--revoke", "-revoke":
			opts.revoke = true
		case "--help", "-h":
			return adminCommandOptions{}, errors.New("usage: metaserver admin [--revoke] <account-id>")
		default:
			if strings.HasPrefix(arg, "-") {
				return adminCommandOptions{}, fmt.Errorf("unknown flag %q", arg)
			}
			if rawID != "" {
				return adminCommandOptions{}, errors.New("expected exactly one account identifier")
			}
			rawID = arg
		}
	}
	if rawID == "" {
		return adminCommandOptions{}, errors.New("usage: metaserver admin [--revoke] <account-id>")
	}
	id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
	if err != nil || id <= 0 {
		return adminCommandOptions{}, errors.New("invalid account identifier: must be a positive integer")
	}
	opts.userID = id
	return opts, nil
}

// applyAdminRole promotes an existing account to ADMIN, or with --revoke
// removes ADMIN and ensures the baseline USER role remains assigned.
func applyAdminRole(ctx context.Context, db *storage.DB, opts adminCommandOptions, stdout io.Writer) error {
	accounts := storage.NewAccountRepository(db)
	if _, err := accounts.GetUserByID(ctx, opts.userID); err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			return fmt.Errorf("account %d not found", opts.userID)
		}
		return fmt.Errorf("load account: %w", err)
	}
	rbac := storage.NewRBACRepository(db)
	if opts.revoke {
		removed, err := rbac.RemoveUserRoleByCode(ctx, opts.userID, auth.RoleAdminCode)
		if err != nil {
			return fmt.Errorf("revoke ADMIN role: %w", err)
		}
		if _, err := rbac.EnsureUserRoleByCode(ctx, opts.userID, roleUserCode, 0); err != nil {
			return fmt.Errorf("assign USER role: %w", err)
		}
		if removed {
			fmt.Fprintf(stdout, "Account %d reverted to USER (ADMIN role revoked).\n", opts.userID)
		} else {
			fmt.Fprintf(stdout, "Account %d did not have the ADMIN role; USER role ensured.\n", opts.userID)
		}
		return nil
	}
	changed, err := rbac.EnsureUserRoleByCode(ctx, opts.userID, auth.RoleAdminCode, 0)
	if err != nil {
		return fmt.Errorf("grant ADMIN role: %w", err)
	}
	if changed {
		fmt.Fprintf(stdout, "Account %d promoted to ADMIN.\n", opts.userID)
	} else {
		fmt.Fprintf(stdout, "Account %d already has the ADMIN role.\n", opts.userID)
	}
	return nil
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
	rbac := storage.NewRBACRepository(db)
	authSvc, err := auth.NewService(auth.Config{
		GoogleClientID:      cfg.OIDCGoogleClientID,
		GoogleClientSecret:  cfg.OIDCGoogleClientSecret,
		DiscordClientID:     cfg.OIDCDiscordClientID,
		DiscordClientSecret: cfg.OIDCDiscordClientSecret,
		PublicBaseURL:       cfg.PublicBaseURL,
		CookieSecret:        cfg.AuthCookieSecret,
		CookieSecure:        cfg.CookieSecure,
		CookieSameSite:      cfg.CookieSameSite,
	}, accounts, accounts, rbac, logger)
	if err != nil {
		return err
	}

	// Bootstrap the first administrators from ADMIN_ALLOWLIST (entries
	// are "provider:subject" or a bare subject matched against any
	// provider). Identities that are not registered yet are skipped; an
	// existing admin can grant ADMIN later from the admin UI.
	bootstrapAdminAllowlist(ctx, rbac, cfg.AdminAllowlist, logger)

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

// bootstrapAdminAllowlist grants the ADMIN role to accounts already
// registered for the configured ADMIN_ALLOWLIST entries. It is the
// documented, secret-free way to provision the first administrator: the
// allowlist lives in configuration, never in code. Subject values are
// never logged.
func bootstrapAdminAllowlist(ctx context.Context, rbac *storage.RBACRepository, allowlist []string, logger *slog.Logger) {
	if len(allowlist) == 0 {
		return
	}
	granted := 0
	for _, entry := range allowlist {
		provider, subject := parseAllowlistEntry(entry)
		if provider != "" {
			ok, err := rbac.EnsureUserRoleByProviderIdentity(ctx, provider, subject, "ADMIN")
			if err != nil {
				logger.Error("admin_allowlist_bootstrap_failed", "provider", provider, "error", err)
				continue
			}
			if ok {
				granted++
			}
			continue
		}
		// A bare subject is matched against every configured provider.
		for _, p := range []string{domain.ProviderGoogle, domain.ProviderDiscord} {
			ok, err := rbac.EnsureUserRoleByProviderIdentity(ctx, p, subject, "ADMIN")
			if err != nil {
				logger.Error("admin_allowlist_bootstrap_failed", "provider", p, "error", err)
				continue
			}
			if ok {
				granted++
				break
			}
		}
	}
	logger.Info("admin_allowlist_bootstrap", "entries", len(allowlist), "granted", granted)
}

// parseAllowlistEntry splits an ADMIN_ALLOWLIST entry into a provider and
// a subject. Entries without a recognized "provider:" prefix are treated
// as bare subjects (empty provider).
func parseAllowlistEntry(entry string) (provider, subject string) {
	entry = strings.TrimSpace(entry)
	if prefix, rest, ok := strings.Cut(entry, ":"); ok {
		if prefix == domain.ProviderGoogle || prefix == domain.ProviderDiscord {
			return prefix, strings.TrimSpace(rest)
		}
	}
	return "", entry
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
