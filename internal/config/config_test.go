package config

import (
	"os"
	"strconv"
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

func TestLoadDotEnv(t *testing.T) {
	t.Chdir(t.TempDir())
	// Make sure the variables used below are absent from the real
	// environment so the .env values can be applied (and are cleaned up
	// afterwards, even though loadDotEnv sets them via os.Setenv).
	unsetEnv(t, "HTTP_ADDR", "DOTENV_PLAIN", "DOTENV_EXPORTED", "DOTENV_QUOTED", "DOTENV_SPACED")

	writeFile(t, ".env", `
# full-line comment
HTTP_ADDR=127.0.0.1:9999
DOTENV_PLAIN=plain-value

export DOTENV_EXPORTED="exported value"
DOTENV_QUOTED='single quoted'

   # indented comment
DOTENV_SPACED =   spaced value   
`)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:9999" {
		t.Errorf("HTTPAddr = %q, want the .env value %q", cfg.HTTPAddr, "127.0.0.1:9999")
	}
	if got := os.Getenv("DOTENV_PLAIN"); got != "plain-value" {
		t.Errorf("DOTENV_PLAIN = %q, want %q", got, "plain-value")
	}
	if got := os.Getenv("DOTENV_EXPORTED"); got != "exported value" {
		t.Errorf("DOTENV_EXPORTED = %q, want %q (export prefix and quotes stripped)", got, "exported value")
	}
	if got := os.Getenv("DOTENV_QUOTED"); got != "single quoted" {
		t.Errorf("DOTENV_QUOTED = %q, want %q (single quotes stripped)", got, "single quoted")
	}
	if got := os.Getenv("DOTENV_SPACED"); got != "spaced value" {
		t.Errorf("DOTENV_SPACED = %q, want %q (whitespace trimmed)", got, "spaced value")
	}
}

func TestLoadDotEnvRealEnvWins(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HTTP_ADDR", "127.0.0.1:7777")
	t.Setenv("DOTENV_PRECEDENCE", "from-env")

	writeFile(t, ".env", "HTTP_ADDR=127.0.0.1:9999\nDOTENV_PRECEDENCE=from-file\n")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:7777" {
		t.Errorf("HTTPAddr = %q, want the real environment value %q", cfg.HTTPAddr, "127.0.0.1:7777")
	}
	if got := os.Getenv("DOTENV_PRECEDENCE"); got != "from-env" {
		t.Errorf("DOTENV_PRECEDENCE = %q, want the real environment value %q", got, "from-env")
	}
}

func TestLoadDotEnvMissingFileIsIgnored(t *testing.T) {
	t.Chdir(t.TempDir())
	unsetEnv(t, "HTTP_ADDR")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() with no .env file returned error: %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q, want the default %q", cfg.HTTPAddr, ":8080")
	}
}

func TestLoadDotEnvMalformedLine(t *testing.T) {
	t.Chdir(t.TempDir())

	// The malformed line looks like a secret value; the error must report
	// the line number only and never echo the contents.
	writeFile(t, ".env", "DOTENV_OK=fine\nsuper-secret-value-without-equals\n")
	unsetEnv(t, "DOTENV_OK")

	_, err := Load()
	if err == nil {
		t.Fatal("Load() with malformed .env = nil, want error")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("Load() error = %q, want it to reference line 2", err)
	}
	if strings.Contains(err.Error(), "super-secret-value") {
		t.Errorf("Load() error = %q, must not echo .env contents", err)
	}
}

func TestParseDotEnvSyntax(t *testing.T) {
	data := []byte(strings.Join([]string{
		"# comment",
		"",
		"   ",
		"PLAIN=value",
		"export EXPORTED=exported",
		"export TABBED=\ttabbed",
		`DOUBLE="double quoted"`,
		`SINGLE='single quoted'`,
		`UNBALANCED="oops`,
		"EMPTY=",
		"SPACED_KEY =   spaced value   ",
		"LAST=last wins",
		"LAST=second wins",
	}, "\n"))

	got, err := parseDotEnv(data)
	if err != nil {
		t.Fatalf("parseDotEnv() returned error: %v", err)
	}
	want := map[string]string{
		"PLAIN":      "value",
		"EXPORTED":   "exported",
		"TABBED":     "tabbed",
		"DOUBLE":     "double quoted",
		"SINGLE":     "single quoted",
		"UNBALANCED": `"oops`,
		"EMPTY":      "",
		"SPACED_KEY": "spaced value",
		"LAST":       "second wins",
	}
	if len(got) != len(want) {
		t.Fatalf("parseDotEnv() = %d entries, want %d: %v", len(got), len(want), got)
	}
	for key, wantValue := range want {
		if got[key] != wantValue {
			t.Errorf("parseDotEnv()[%q] = %q, want %q", key, got[key], wantValue)
		}
	}
}

func TestParseDotEnvMalformed(t *testing.T) {
	tests := []struct {
		name string
		data string
		line int
	}{
		{name: "missing equals sign", data: "NO_EQUALS_HERE", line: 1},
		{name: "empty key", data: "=orphan-value", line: 1},
		{name: "key with spaces", data: "BAD KEY=value", line: 1},
		{name: "line number reported", data: "OK=1\n# comment\n\nBROKEN", line: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseDotEnv([]byte(tt.data))
			if err == nil {
				t.Fatalf("parseDotEnv(%q) = nil, want error", tt.data)
			}
			if !strings.Contains(err.Error(), "malformed line") {
				t.Errorf("parseDotEnv() error = %q, want a malformed-line error", err)
			}
			if !strings.Contains(err.Error(), "line "+strconv.Itoa(tt.line)) {
				t.Errorf("parseDotEnv() error = %q, want it to reference line %d", err, tt.line)
			}
		})
	}
}

// unsetEnv removes the given variables from the process environment for the
// duration of the test and restores their previous values afterwards.
func unsetEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		key := key
		old, had := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
		t.Cleanup(func() {
			if had {
				if err := os.Setenv(key, old); err != nil {
					t.Errorf("restore %s: %v", key, err)
				}
				return
			}
			if err := os.Unsetenv(key); err != nil {
				t.Errorf("unset %s: %v", key, err)
			}
		})
	}
}

// writeFile writes content to name relative to the current working
// directory (the temp directory is removed automatically by t.Chdir).
func writeFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}
