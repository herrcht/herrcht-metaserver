package config

import (
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("PUBLIC_BASE_URL", "")
	t.Setenv("DB_DRIVER", "")
	t.Setenv("DB_DSN", "")
	t.Setenv("CORS_ALLOWED_ORIGINS", "")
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
}

func TestLoadOverrides(t *testing.T) {
	t.Setenv("HTTP_ADDR", "127.0.0.1:9090")
	t.Setenv("PUBLIC_BASE_URL", "https://meta.example.com")
	t.Setenv("DB_DRIVER", "postgres")
	t.Setenv("DB_DSN", "postgres://user:pass@localhost:5432/metaserver")
	t.Setenv("CORS_ALLOWED_ORIGINS", "https://app.example.com, https://admin.example.com")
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
		AppEnv:             EnvProduction,
	}
}
