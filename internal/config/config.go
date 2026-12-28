// Package config loads and validates environment-based configuration for
// the herrcht metaserver.
package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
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
	AdminAllowlist []string
	// AppEnv identifies the deployment environment.
	AppEnv EnvName
}

// Load reads configuration from environment variables and validates it.
// Unset variables fall back to sane local-development defaults.
func Load() (Config, error) {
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
		AppEnv:                  EnvName(getEnv("APP_ENV", string(EnvDevelopment))),
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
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
