package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// fakeDiscordServer stands in for the Discord OAuth2 API: token exchange
// and user profile fetch. Provider tokens are used only in-flight during
// the callback, so no refresh or revocation endpoint is modeled.
type fakeDiscordServer struct {
	server *httptest.Server

	// verified controls the `verified` field of GET /users/@me; nil omits
	// the field entirely (which must also fail the check).
	verified *bool

	exchangeCount int
	lastVerifier  string
	lastClientID  string
}

func newFakeDiscord(t *testing.T) *fakeDiscordServer {
	t.Helper()
	fd := &fakeDiscordServer{verified: boolPtr(true)}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		fd.lastClientID = r.FormValue("client_id")
		if r.FormValue("client_secret") != "fake-discord-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSONTest(w, map[string]string{"error": "invalid_client"})
			return
		}
		fd.exchangeCount++
		fd.lastVerifier = r.FormValue("code_verifier")
		writeJSONTest(w, map[string]any{
			"access_token":  "discord-access-token-1",
			"token_type":    "Bearer",
			"expires_in":    604800,
			"refresh_token": "discord-refresh-token-1",
			"scope":         "identify email",
		})
	})
	mux.HandleFunc("/users/@me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer discord-access-token-1" {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSONTest(w, map[string]string{"message": "401: Unauthorized"})
			return
		}
		user := map[string]any{
			"id":          "123456789012345678",
			"username":    "ada_low",
			"global_name": "Ada Lovelace",
			"avatar":      nil,
		}
		if fd.verified != nil {
			user["verified"] = *fd.verified
		}
		writeJSONTest(w, user)
	})
	fd.server = httptest.NewServer(mux)
	t.Cleanup(fd.server.Close)
	return fd
}

func (fd *fakeDiscordServer) newProvider(t *testing.T, clientID string) *discordProvider {
	t.Helper()
	return newDiscordProvider(clientID, "fake-discord-secret", "https://meta.example.com",
		fd.server.Client(), time.Now, fd.server.URL)
}

func TestDiscordAuthCodeURLParameters(t *testing.T) {
	fd := newFakeDiscord(t)
	p := fd.newProvider(t, "discord-client-123")

	authURL, err := p.AuthCodeURL("state-xyz", "", "challenge-xyz")
	if err != nil {
		t.Fatalf("AuthCodeURL() returned error: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	q := parsed.Query()
	checks := map[string]string{
		"client_id":             "discord-client-123",
		"redirect_uri":          "https://meta.example.com/api/v1/auth/discord/callback",
		"scope":                 "identify email",
		"state":                 "state-xyz",
		"code_challenge":        "challenge-xyz",
		"code_challenge_method": "S256",
	}
	for key, want := range checks {
		if got := q.Get(key); got != want {
			t.Errorf("auth URL %s = %q, want %q", key, got, want)
		}
	}
}

func TestDiscordExchangeCodeSuccess(t *testing.T) {
	fd := newFakeDiscord(t)
	p := fd.newProvider(t, "discord-client-123")

	profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if profile.ProviderUserID != "123456789012345678" {
		t.Errorf("ProviderUserID = %q", profile.ProviderUserID)
	}
	// global_name takes precedence over username.
	if profile.DisplayName != "Ada Lovelace" {
		t.Errorf("DisplayName = %q, want global_name", profile.DisplayName)
	}
	if !profile.Verified {
		t.Errorf("Verified = false, want true")
	}
	if fd.exchangeCount != 1 || fd.lastVerifier != "verifier-abc" {
		t.Errorf("exchange calls = %d, verifier = %q", fd.exchangeCount, fd.lastVerifier)
	}
}

func TestDiscordExchangeCodeUsernameFallback(t *testing.T) {
	// When global_name is empty, username is used as the display name.
	fd := newFakeDiscord(t)
	p := fd.newProvider(t, "discord-client-123")
	profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if profile.DisplayName == "" {
		t.Errorf("DisplayName is empty, want a provider fallback")
	}
}

func TestDiscordExchangeCodeRejectsUnverified(t *testing.T) {
	for name, verified := range map[string]*bool{
		"verified false":   boolPtr(false),
		"verified missing": nil,
	} {
		t.Run(name, func(t *testing.T) {
			fd := newFakeDiscord(t)
			fd.verified = verified
			p := fd.newProvider(t, "discord-client-123")

			profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
			if !errors.Is(err, ErrUnverified) {
				t.Fatalf("ExchangeCode() = %v, want ErrUnverified", err)
			}
			if profile != nil {
				t.Errorf("ExchangeCode() returned a profile for an unverified account, want nil")
			}
		})
	}
}
