package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("PUBLIC_BASE_URL", "")
	t.Setenv("DB_DRIVER", "")
	t.Setenv("DB_DSN", "")
	t.Setenv("CORS_ALLOWED_ORIGINS", "")
	t.Setenv("SESSION_SECRET", "")
	t.Setenv("AUTH_COOKIE_SECRET", "")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("COOKIE_SAMESITE", "")
	t.Setenv("AUTH_REFRESH_INTERVAL", "")
	t.Setenv("APP_ENV", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q, want %q", cfg.HTTPAddr, ":8080")
	}
	if cfg.PublicBaseURL != "http://localhost:8080" {
		t.Errorf("PublicBaseURL = %q, want %q", cfg.PublicBaseURL, "http://localhost:8080")
	}
	if cfg.DBDriver != "sqlite" {
		t.Errorf("DBDriver = %q, want %q", cfg.DBDriver, "sqlite")
	}
	if cfg.DBDSN != "data/metaserver.db" {
		t.Errorf("DBDSN = %q, want %q", cfg.DBDSN, "data/metaserver.db")
	}
	if len(cfg.CORSAllowedOrigins) != 0 {
		t.Errorf("CORSAllowedOrigins = %v, want empty", cfg.CORSAllowedOrigins)
	}
	if cfg.AppEnv != EnvDevelopment {
		t.Errorf("AppEnv = %q, want %q", cfg.AppEnv, EnvDevelopment)
	}
	// Development generates an ephemeral cookie secret when unset.
	if cfg.AuthCookieSecret == "" {
		t.Errorf("AuthCookieSecret is empty, want an ephemeral development secret")
	}
	if cfg.CookieSecure {
		t.Errorf("CookieSecure = true, want false in development")
	}
	if cfg.CookieSameSite != "Lax" {
		t.Errorf("CookieSameSite = %q, want Lax", cfg.CookieSameSite)
	}
	if cfg.AuthRefreshInterval != 30*time.Minute {
		t.Errorf("AuthRefreshInterval = %v, want 30m", cfg.AuthRefreshInterval)
	}
}

func TestLoadCookieSecret(t *testing.T) {
	t.Setenv("APP_ENV", "development")

	t.Run("SESSION_SECRET wins", func(t *testing.T) {
		t.Setenv("SESSION_SECRET", "primary-secret")
		t.Setenv("AUTH_COOKIE_SECRET", "fallback-secret")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() returned error: %v", err)
		}
		if cfg.AuthCookieSecret != "primary-secret" {
			t.Errorf("AuthCookieSecret = %q, want the SESSION_SECRET value", cfg.AuthCookieSecret)
		}
	})

	t.Run("AUTH_COOKIE_SECRET fallback", func(t *testing.T) {
		t.Setenv("SESSION_SECRET", "")
		t.Setenv("AUTH_COOKIE_SECRET", "fallback-secret")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() returned error: %v", err)
		}
		if cfg.AuthCookieSecret != "fallback-secret" {
			t.Errorf("AuthCookieSecret = %q, want the AUTH_COOKIE_SECRET value", cfg.AuthCookieSecret)
		}
	})
}

func TestLoadProductionRequiresCookieSecret(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("SESSION_SECRET", "")
	t.Setenv("AUTH_COOKIE_SECRET", "")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://herrcht.fgd-sys.site")
	t.Setenv("PUBLIC_BASE_URL", "https://meta.example.com")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SESSION_SECRET") {
		t.Errorf("Load(production, no secret) = %v, want a SESSION_SECRET error", err)
	}
}

func TestLoadCookieSecureOverride(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("SESSION_SECRET", "test-secret")

	t.Setenv("COOKIE_SECURE", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if !cfg.CookieSecure {
		t.Errorf("CookieSecure = false, want true from COOKIE_SECURE=true")
	}

	t.Setenv("COOKIE_SECURE", "not-a-bool")
	if _, err := Load(); err == nil {
		t.Errorf("Load(COOKIE_SECURE=not-a-bool) = nil, want parse error")
	}
}

func TestLoadRefreshInterval(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("SESSION_SECRET", "test-secret")

	t.Setenv("AUTH_REFRESH_INTERVAL", "45m")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.AuthRefreshInterval != 45*time.Minute {
		t.Errorf("AuthRefreshInterval = %v, want 45m", cfg.AuthRefreshInterval)
	}

	t.Setenv("AUTH_REFRESH_INTERVAL", "0s")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load(0s) returned error: %v", err)
	}
	if cfg.AuthRefreshInterval != 0 {
		t.Errorf("AuthRefreshInterval = %v, want 0 (disabled)", cfg.AuthRefreshInterval)
	}

	t.Setenv("AUTH_REFRESH_INTERVAL", "garbage")
	if _, err := Load(); err == nil {
		t.Errorf("Load(AUTH_REFRESH_INTERVAL=garbage) = nil, want parse error")
	}
}

func TestValidateCookieSameSite(t *testing.T) {
	cfg := validDevConfig()
	cfg.CookieSameSite = "Bogus"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "COOKIE_SAMESITE") {
		t.Errorf("Validate(CookieSameSite=Bogus) = %v, want error", err)
	}

	cfg = validDevConfig()
	cfg.CookieSameSite = "None"
	cfg.CookieSecure = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "COOKIE_SECURE") {
		t.Errorf("Validate(SameSite=None, insecure) = %v, want error", err)
	}

	cfg = validDevConfig()
	cfg.CookieSameSite = "None"
	cfg.CookieSecure = true
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate(SameSite=None, secure) = %v, want nil", err)
	}

	cfg = validDevConfig()
	cfg.AuthRefreshInterval = -time.Second
	if err := cfg.Validate(); err == nil {
		t.Errorf("Validate(negative refresh interval) = nil, want error")
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Setenv("HTTP_ADDR", "127.0.0.1:9090")
	t.Setenv("PUBLIC_BASE_URL", "https://meta.example.com")
	t.Setenv("DB_DRIVER", "postgres")
	t.Setenv("DB_DSN", "postgres://user:pass@localhost:5432/metaserver")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com, https://admin.example.com")
	t.Setenv("SESSION_SECRET", "override-cookie-secret")
	t.Setenv("APP_ENV", "production")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Errorf("HTTPAddr = %q", cfg.HTTPAddr)
	}
	if cfg.DBDriver != "postgres" {
		t.Errorf("DBDriver = %q", cfg.DBDriver)
	}
	want := []string{"https://app.example.com", "https://admin.example.com"}
	if len(cfg.CORSAllowedOrigins) != len(want) {
		t.Fatalf("CORSAllowedOrigins = %v, want %v", cfg.CORSAllowedOrigins, want)
	}
	for i := range want {
		if cfg.CORSAllowedOrigins[i] != want[i] {
			t.Errorf("CORSAllowedOrigins[%d] = %q, want %q", i, cfg.CORSAllowedOrigins[i], want[i])
		}
	}
	if !cfg.IsProduction() {
		t.Errorf("IsProduction() = false, want true")
	}
}

func TestLoadOIDCAndAdminAllowlist(t *testing.T) {
	t.Setenv("OIDC_GOOGLE_CLIENT_ID", "google-client-id")
	t.Setenv("OIDC_GOOGLE_CLIENT_SECRET", "google-client-secret")
	t.Setenv("OIDC_DISCORD_CLIENT_ID", "discord-client-id")
	t.Setenv("OIDC_DISCORD_CLIENT_SECRET", "discord-client-secret")
	t.Setenv("ADMIN_ALLOWLIST", " subject-1 , subject-2 ")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.OIDCGoogleClientID != "google-client-id" || cfg.OIDCGoogleClientSecret != "google-client-secret" {
		t.Errorf("Google OIDC credentials not loaded: %q", cfg.OIDCGoogleClientID)
	}
	if cfg.OIDCDiscordClientID != "discord-client-id" || cfg.OIDCDiscordClientSecret != "discord-client-secret" {
		t.Errorf("Discord OIDC credentials not loaded: %q", cfg.OIDCDiscordClientID)
	}
	want := []string{"subject-1", "subject-2"}
	if len(cfg.AdminAllowlist) != len(want) {
		t.Fatalf("AdminAllowlist = %v, want %v", cfg.AdminAllowlist, want)
	}
	for i := range want {
		if cfg.AdminAllowlist[i] != want[i] {
			t.Errorf("AdminAllowlist[%d] = %q, want %q", i, cfg.AdminAllowlist[i], want[i])
		}
	}
}

func TestLoadOIDCCredentialsDefaultEmpty(t *testing.T) {
	t.Setenv("OIDC_GOOGLE_CLIENT_ID", "")
	t.Setenv("OIDC_GOOGLE_CLIENT_SECRET", "")
	t.Setenv("OIDC_DISCORD_CLIENT_ID", "")
	t.Setenv("OIDC_DISCORD_CLIENT_SECRET", "")
	t.Setenv("ADMIN_ALLOWLIST", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.OIDCGoogleClientID != "" || cfg.OIDCGoogleClientSecret != "" ||
		cfg.OIDCDiscordClientID != "" || cfg.OIDCDiscordClientSecret != "" {
		t.Errorf("OIDC credentials should default to empty, got %+v", cfg)
	}
	if len(cfg.AdminAllowlist) != 0 {
		t.Errorf("AdminAllowlist = %v, want empty", cfg.AdminAllowlist)
	}
}

func TestValidateOIDCCredentialsMustBePaired(t *testing.T) {
	cfg := validDevConfig()
	cfg.OIDCGoogleClientID = "client-id-only"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "OIDC_GOOGLE") {
		t.Errorf("Validate(id-only Google creds) = %v, want pairing error", err)
	}

	cfg = validDevConfig()
	cfg.OIDCDiscordClientSecret = "secret-only"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "OIDC_DISCORD") {
		t.Errorf("Validate(secret-only Discord creds) = %v, want pairing error", err)
	}

	cfg = validDevConfig()
	cfg.OIDCGoogleClientID = "id"
	cfg.OIDCGoogleClientSecret = "secret"
	cfg.OIDCDiscordClientID = "id"
	cfg.OIDCDiscordClientSecret = "secret"
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate(paired creds) = %v, want nil", err)
	}
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantSub string
	}{
		{
			name:    "empty http addr",
			mutate:  func(c *Config) { c.HTTPAddr = "" },
			wantSub: "HTTP_ADDR",
		},
		{
			name:    "unknown app env",
			mutate:  func(c *Config) { c.AppEnv = "staging" },
			wantSub: "APP_ENV",
		},
		{
			name:    "unknown db driver",
			mutate:  func(c *Config) { c.DBDriver = "mysql" },
			wantSub: "DB_DRIVER",
		},
		{
			name:    "postgres without dsn",
			mutate:  func(c *Config) { c.DBDriver = "postgres"; c.DBDSN = "" },
			wantSub: "DB_DSN",
		},
		{
			name:    "invalid public base url",
			mutate:  func(c *Config) { c.PublicBaseURL = "not a url" },
			wantSub: "PUBLIC_BASE_URL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validDevConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tt.wantSub)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("Validate() error = %q, want it to mention %q", err, tt.wantSub)
			}
		})
	}
}

func TestValidateProductionRequirements(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantSub string
	}{
		{
			name:    "http base url rejected",
			mutate:  func(c *Config) { c.PublicBaseURL = "http://meta.example.com" },
			wantSub: "https",
		},
		{
			name:    "missing cors allowlist rejected",
			mutate:  func(c *Config) { c.CORSAllowedOrigins = nil },
			wantSub: "CORS_ALLOWED_ORIGINS",
		},
		{
			name: "wildcard cors origin rejected",
			mutate: func(c *Config) {
				c.CORSAllowedOrigins = []string{"*"}
			},
			wantSub: `"*"`,
		},
		{
			name: "invalid cors origin rejected",
			mutate: func(c *Config) {
				c.CORSAllowedOrigins = []string{"not-an-origin"}
			},
			wantSub: "CORS origin",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validProdConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tt.wantSub)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("Validate() error = %q, want it to mention %q", err, tt.wantSub)
			}
		})
	}
}

func TestValidateProductionAcceptsValidConfig(t *testing.T) {
	if err := validProdConfig().Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}

func validDevConfig() Config {
	return Config{
		HTTPAddr:           ":8080",
		PublicBaseURL:      "http://localhost:8080",
		DBDriver:           "sqlite",
		DBDSN:              "data/metaserver.db",
		CORSAllowedOrigins: []string{"http://localhost:5173"},
		AuthCookieSecret:   "dev-cookie-secret",
		CookieSameSite:     "Lax",
		AppEnv:             EnvDevelopment,
	}
}

func validProdConfig() Config {
	return Config{
		HTTPAddr:           ":8080",
		PublicBaseURL:      "https://meta.example.com",
		DBDriver:           "postgres",
		DBDSN:              "postgres://user:pass@db:5432/metaserver",
		CORSAllowedOrigins: []string{"https://herrcht.fgd-sys.site"},
		AuthCookieSecret:   "prod-cookie-secret-value",
		CookieSecure:       true,
		CookieSameSite:     "Lax",
		AppEnv:             EnvProduction,
	}
}
