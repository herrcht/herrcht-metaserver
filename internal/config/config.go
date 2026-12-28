// Package config loads and validates environment-based configuration for
// the herrcht metaserver.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// EnvName is the set of supported deployment environments.
type EnvName string

// Supported environments.
const (
	EnvDevelopment EnvName = "development"
	EnvTest        EnvName = "test"
	EnvProduction  EnvName = "production"
)

// Config holds all runtime configuration for the metaserver.
type Config struct {
	// HTTPAddr is the TCP address the HTTP server listens on (e.g. ":8080").
	HTTPAddr string
	// PublicBaseURL is the externally reachable base URL of the service.
	PublicBaseURL string
	// DBDriver selects the database backend: "sqlite" or "postgres".
	DBDriver string
	// DBDSN is the database connection string (file path for SQLite,
	// connection URL for PostgreSQL).
	DBDSN string
	// CORSAllowedOrigins is the strict allowlist of origins permitted to
	// call the API. Never "*" in production.
	CORSAllowedOrigins []string
	// OIDCGoogleClientID and OIDCGoogleClientSecret are the Google OIDC
	// client credentials. Empty values disable the provider.
	OIDCGoogleClientID     string
	OIDCGoogleClientSecret string
	// OIDCDiscordClientID and OIDCDiscordClientSecret are the Discord OIDC
	// client credentials. Empty values disable the provider.
	OIDCDiscordClientID     string
	OIDCDiscordClientSecret string
	// AdminAllowlist lists the OIDC subject IDs granted catalog admin
	// rights (e.g. managing the `official` flag and moderating content).
	// RBAC itself is out of scope until a later issue; the value is loaded
	// but not yet consumed.
	AdminAllowlist []string
	// AuthCookieSecret is the key material used to seal and open the
	// encrypted HTTP-only authentication cookies (AES-256-GCM via HKDF).
	// Sourced from SESSION_SECRET (or AUTH_COOKIE_SECRET as a fallback).
	// Required in production; generated ephemerally in development when
	// unset, which invalidates cookies across restarts.
	AuthCookieSecret string
	// CookieSecure controls the Secure flag on auth cookies. Defaults to
	// true in production and false otherwise; override with COOKIE_SECURE.
	CookieSecure bool
	// CookieSameSite is the SameSite attribute for auth cookies:
	// "Lax" (default), "Strict", or "None". "None" requires CookieSecure.
	CookieSameSite string
	// AuthRefreshInterval is how old an access token may become before a
	// transparent refresh is attempted while a refresh token is available.
	// Zero disables proactive refresh; expiry-based refresh always applies.
	AuthRefreshInterval time.Duration
	// AppEnv identifies the deployment environment.
	AppEnv EnvName
}

// Load reads configuration from environment variables and validates it.
// Unset variables fall back to sane local-development defaults. Before any
// variable is read, a `.env` file in the current working directory is
// loaded (if present); real environment variables always take precedence
// over `.env` values.
func Load() (Config, error) {
	if err := loadDotEnv(); err != nil {
		return Config{}, err
	}

	cookieSecure, err := loadCookieSecure(getEnv("COOKIE_SECURE", ""))
	if err != nil {
		return Config{}, err
	}
	refreshInterval, err := time.ParseDuration(getEnv("AUTH_REFRESH_INTERVAL", "30m"))
	if err != nil {
		return Config{}, fmt.Errorf("config: AUTH_REFRESH_INTERVAL is not a valid duration (got %q)",
			getEnv("AUTH_REFRESH_INTERVAL", "30m"))
	}

	cfg := Config{
		HTTPAddr:                getEnv("HTTP_ADDR", ":8080"),
		PublicBaseURL:           getEnv("PUBLIC_BASE_URL", "http://localhost:8080"),
		DBDriver:                getEnv("DB_DRIVER", "sqlite"),
		DBDSN:                   getEnv("DB_DSN", "data/metaserver.db"),
		CORSAllowedOrigins:      splitList(getEnv("CORS_ALLOWED_ORIGINS", "")),
		OIDCGoogleClientID:      getEnv("OIDC_GOOGLE_CLIENT_ID", ""),
		OIDCGoogleClientSecret:  getEnv("OIDC_GOOGLE_CLIENT_SECRET", ""),
		OIDCDiscordClientID:     getEnv("OIDC_DISCORD_CLIENT_ID", ""),
		OIDCDiscordClientSecret: getEnv("OIDC_DISCORD_CLIENT_SECRET", ""),
		AdminAllowlist:          splitList(getEnv("ADMIN_ALLOWLIST", "")),
		AuthCookieSecret:        loadCookieSecret(),
		CookieSecure:            cookieSecure,
		CookieSameSite:          getEnv("COOKIE_SAMESITE", "Lax"),
		AuthRefreshInterval:     refreshInterval,
		AppEnv:                  EnvName(getEnv("APP_ENV", string(EnvDevelopment))),
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// loadCookieSecret resolves the auth cookie encryption secret from
// SESSION_SECRET, falling back to AUTH_COOKIE_SECRET. When unset outside
// production an ephemeral random secret is generated so local development
// keeps working without setup (cookies then do not survive restarts).
func loadCookieSecret() string {
	if secret := getEnv("SESSION_SECRET", ""); secret != "" {
		return secret
	}
	if secret := getEnv("AUTH_COOKIE_SECRET", ""); secret != "" {
		return secret
	}
	if env := EnvName(getEnv("APP_ENV", string(EnvDevelopment))); env == EnvProduction {
		return "" // rejected by Validate.
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "" // crypto/rand failure: production rejects, dev degrades.
	}
	return hex.EncodeToString(b[:])
}

// loadCookieSecure parses the optional COOKIE_SECURE override. When unset,
// cookies are Secure in production and not in other environments.
func loadCookieSecure(raw string) (bool, error) {
	if raw == "" {
		return EnvName(getEnv("APP_ENV", string(EnvDevelopment))) == EnvProduction, nil
	}
	secure, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("config: COOKIE_SECURE must be a boolean (got %q)", raw)
	}
	return secure, nil
}

// Validate checks the configuration for internal consistency and enforces
// the security baseline required for production deployments.
func (c Config) Validate() error {
	if c.HTTPAddr == "" {
		return fmt.Errorf("config: HTTP_ADDR must not be empty")
	}
	switch c.AppEnv {
	case EnvDevelopment, EnvTest, EnvProduction:
	default:
		return fmt.Errorf("config: APP_ENV must be one of %q, %q, %q (got %q)",
			EnvDevelopment, EnvTest, EnvProduction, string(c.AppEnv))
	}
	switch c.DBDriver {
	case "sqlite", "postgres":
	default:
		return fmt.Errorf("config: DB_DRIVER must be \"sqlite\" or \"postgres\" (got %q)", c.DBDriver)
	}
	if c.DBDriver == "postgres" && c.DBDSN == "" {
		return fmt.Errorf("config: DB_DSN is required when DB_DRIVER is \"postgres\"")
	}

	// OIDC client credentials must always be provided as a pair; a client
	// ID without its secret (or vice versa) is a misconfiguration.
	if (c.OIDCGoogleClientID == "") != (c.OIDCGoogleClientSecret == "") {
		return fmt.Errorf("config: OIDC_GOOGLE_CLIENT_ID and OIDC_GOOGLE_CLIENT_SECRET must be set together")
	}
	if (c.OIDCDiscordClientID == "") != (c.OIDCDiscordClientSecret == "") {
		return fmt.Errorf("config: OIDC_DISCORD_CLIENT_ID and OIDC_DISCORD_CLIENT_SECRET must be set together")
	}

	// Stateless auth cookies are sealed with AuthCookieSecret; production
	// must provision a stable secret, otherwise every restart (and every
	// instance behind a load balancer) would invalidate all sessions.
	if c.AppEnv == EnvProduction && c.AuthCookieSecret == "" {
		return fmt.Errorf("config: SESSION_SECRET is required in production (AUTH_COOKIE_SECRET accepted as a fallback)")
	}
	switch c.CookieSameSite {
	case "Lax", "Strict", "None":
	default:
		return fmt.Errorf("config: COOKIE_SAMESITE must be \"Lax\", \"Strict\", or \"None\" (got %q)", c.CookieSameSite)
	}
	if c.CookieSameSite == "None" && !c.CookieSecure {
		return fmt.Errorf("config: COOKIE_SAMESITE \"None\" requires COOKIE_SECURE=true")
	}
	if c.AuthRefreshInterval < 0 {
		return fmt.Errorf("config: AUTH_REFRESH_INTERVAL must not be negative")
	}

	parsed, err := url.Parse(c.PublicBaseURL)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("config: PUBLIC_BASE_URL is not a valid URL (got %q)", c.PublicBaseURL)
	}
	if c.AppEnv == EnvProduction {
		if parsed.Scheme != "https" {
			return fmt.Errorf("config: PUBLIC_BASE_URL must use https in production (got %q)", c.PublicBaseURL)
		}
		if len(c.CORSAllowedOrigins) == 0 {
			return fmt.Errorf("config: CORS_ALLOWED_ORIGINS must be set explicitly in production")
		}
		for _, origin := range c.CORSAllowedOrigins {
			if origin == "*" {
				return fmt.Errorf("config: CORS_ALLOWED_ORIGINS must not contain \"*\" in production")
			}
			ou, err := url.Parse(origin)
			if err != nil || ou.Scheme == "" || ou.Host == "" {
				return fmt.Errorf("config: invalid CORS origin %q", origin)
			}
		}
	}
	return nil
}

// IsProduction reports whether the service runs in production mode.
func (c Config) IsProduction() bool {
	return c.AppEnv == EnvProduction
}

// loadDotEnv loads KEY=VALUE pairs from a `.env` file located in the
// current working directory. A missing file is silently ignored so startup
// continues with the existing environment and defaults. File contents (which
// may include secrets such as SESSION_SECRET or OIDC client secrets) are
// never logged.
func loadDotEnv() error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("config: cannot resolve current working directory: %w", err)
	}
	return loadDotEnvFile(filepath.Join(cwd, ".env"))
}

// loadDotEnvFile reads and applies a single .env file. Real environment
// variables always win: os.Setenv is only called for keys that are not
// already present via os.LookupEnv.
func loadDotEnvFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		// Read failures report the path only; contents are never echoed.
		return fmt.Errorf("config: cannot read .env file: %w", err)
	}
	values, err := parseDotEnv(data)
	if err != nil {
		return err
	}
	for key, value := range values {
		if _, exists := os.LookupEnv(key); exists {
			continue // real environment always takes precedence.
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("config: cannot apply .env value for %s: %w", key, err)
		}
	}
	return nil
}

// parseDotEnv parses .env file contents into key/value pairs. It supports
// blank lines, full-line `#` comments, an optional `export ` prefix,
// KEY=VALUE splitting on the first `=`, trimming of surrounding whitespace
// on keys and unquoted values, and stripping of matching surrounding single
// (') or double (") quotes. Malformed non-empty lines return an error that
// references only the line number — never the line contents, which may hold
// secret values.
func parseDotEnv(data []byte) (map[string]string, error) {
	values := make(map[string]string)
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw) // also strips a trailing \r (CRLF files).
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = cutExportPrefix(line)
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !found || key == "" || strings.ContainsAny(key, " \t") {
			return nil, fmt.Errorf("config: malformed line %d in .env file (expected KEY=VALUE)", i+1)
		}
		values[key] = unquote(strings.TrimSpace(value))
	}
	return values, nil
}

// cutExportPrefix removes an optional leading `export ` (or `export\t`)
// prefix from a .env line.
func cutExportPrefix(line string) string {
	if !strings.HasPrefix(line, "export") {
		return line
	}
	rest := line[len("export"):]
	if rest == "" || rest[0] == ' ' || rest[0] == '\t' {
		return strings.TrimSpace(rest)
	}
	return line
}

// unquote strips one matching pair of surrounding single or double quotes.
// Unbalanced or absent quotes are returned unchanged.
func unquote(value string) string {
	if len(value) >= 2 {
		if q := value[0]; (q == '"' || q == '\'') && value[len(value)-1] == q {
			return value[1 : len(value)-1]
		}
	}
	return value
}

// getEnv returns the value of the environment variable or a fallback.
func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

// splitList splits a comma-separated environment value into a trimmed list,
// dropping empty entries.
func splitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
