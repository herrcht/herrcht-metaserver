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

// fakeDiscordServer stands in for the Discord OAuth2 API: token exchange,
// user profile fetch, refresh, and revocation.
type fakeDiscordServer struct {
	server *httptest.Server

	// verified controls the `verified` field of GET /users/@me; nil omits
	// the field entirely (which must also fail the check).
	verified  *bool
	hasAvatar bool

	refreshStatus int
	refreshError  string

	exchangeCount int
	refreshCount  int
	lastVerifier  string
	lastClientID  string
	revokedTokens []string
}

func newFakeDiscord(t *testing.T) *fakeDiscordServer {
	t.Helper()
	fd := &fakeDiscordServer{verified: boolPtr(true), hasAvatar: true}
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
		if r.FormValue("grant_type") == "refresh_token" {
			fd.refreshCount++
			if fd.refreshStatus != 0 {
				w.WriteHeader(fd.refreshStatus)
				writeJSONTest(w, map[string]string{"error": fd.refreshError})
				return
			}
			writeJSONTest(w, map[string]any{
				"access_token":  "discord-access-token-2",
				"token_type":    "Bearer",
				"expires_in":    604800,
				"refresh_token": "discord-refresh-token-2",
				"scope":         "identify email",
			})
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
		if r.Header.Get("Authorization") != "Bearer discord-access-token-1" &&
			r.Header.Get("Authorization") != "Bearer discord-access-token-2" {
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
		if fd.hasAvatar {
			user["avatar"] = "abc123hash"
		}
		writeJSONTest(w, user)
	})
	mux.HandleFunc("/oauth2/token/revoke", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		fd.revokedTokens = append(fd.revokedTokens, r.FormValue("token"))
		w.WriteHeader(http.StatusOK)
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
		"response_type":         "code",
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

	tokens, profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if tokens.AccessToken != "discord-access-token-1" {
		t.Errorf("AccessToken = %q", tokens.AccessToken)
	}
	if tokens.RefreshToken != "discord-refresh-token-1" {
		t.Errorf("RefreshToken = %q", tokens.RefreshToken)
	}
	if tokens.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt is zero")
	}
	if profile.ProviderUserID != "123456789012345678" {
		t.Errorf("ProviderUserID = %q", profile.ProviderUserID)
	}
	// global_name takes precedence over username.
	if profile.DisplayName != "Ada Lovelace" {
		t.Errorf("DisplayName = %q, want global_name", profile.DisplayName)
	}
	if profile.AvatarURL != "https://cdn.discordapp.com/avatars/123456789012345678/abc123hash.png" {
		t.Errorf("AvatarURL = %q", profile.AvatarURL)
	}
	if !profile.Verified {
		t.Errorf("Verified = false, want true")
	}
	if fd.exchangeCount != 1 || fd.lastVerifier != "verifier-abc" {
		t.Errorf("exchange calls = %d, verifier = %q", fd.exchangeCount, fd.lastVerifier)
	}
}

func TestDiscordExchangeCodeNoAvatar(t *testing.T) {
	fd := newFakeDiscord(t)
	fd.hasAvatar = false
	p := fd.newProvider(t, "discord-client-123")

	_, profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if profile.AvatarURL != "" {
		t.Errorf("AvatarURL = %q, want empty when the user has no avatar", profile.AvatarURL)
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

			tokens, profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
			if !errors.Is(err, ErrUnverified) {
				t.Fatalf("ExchangeCode() = %v, want ErrUnverified", err)
			}
			if tokens != nil || profile != nil {
				t.Errorf("ExchangeCode() returned tokens/profile for unverified account, want nil")
			}
		})
	}
}

func TestDiscordRefreshSuccess(t *testing.T) {
	fd := newFakeDiscord(t)
	p := fd.newProvider(t, "discord-client-123")

	tokens, err := p.Refresh(context.Background(), "discord-refresh-token-1")
	if err != nil {
		t.Fatalf("Refresh() returned error: %v", err)
	}
	if tokens.AccessToken != "discord-access-token-2" {
		t.Errorf("AccessToken = %q", tokens.AccessToken)
	}
	if tokens.RefreshToken != "discord-refresh-token-2" {
		t.Errorf("RefreshToken = %q", tokens.RefreshToken)
	}
	if fd.refreshCount != 1 {
		t.Errorf("refresh calls = %d, want 1", fd.refreshCount)
	}
}

func TestDiscordRefreshRevoked(t *testing.T) {
	fd := newFakeDiscord(t)
	fd.refreshStatus = http.StatusBadRequest
	fd.refreshError = "invalid_grant"
	p := fd.newProvider(t, "discord-client-123")

	_, err := p.Refresh(context.Background(), "revoked-token")
	if !errors.Is(err, ErrUpstream) {
		t.Errorf("Refresh(revoked) = %v, want ErrUpstream-wrapped error", err)
	}
}

func TestDiscordRevoke(t *testing.T) {
	fd := newFakeDiscord(t)
	p := fd.newProvider(t, "discord-client-123")

	if err := p.Revoke(context.Background(), "discord-token-to-revoke"); err != nil {
		t.Fatalf("Revoke() returned error: %v", err)
	}
	if len(fd.revokedTokens) != 1 || fd.revokedTokens[0] != "discord-token-to-revoke" {
		t.Errorf("revoked tokens = %v", fd.revokedTokens)
	}
}

func TestDiscordSessionValid(t *testing.T) {
	fd := newFakeDiscord(t)
	p := fd.newProvider(t, "discord-client-123")

	future := &Tokens{AccessToken: "x", ExpiresAt: time.Now().Add(time.Hour)}
	if err := p.SessionValid(context.Background(), future, time.Now()); err != nil {
		t.Errorf("SessionValid(future expiry) = %v, want nil", err)
	}
	past := &Tokens{AccessToken: "x", ExpiresAt: time.Now().Add(-time.Hour)}
	if err := p.SessionValid(context.Background(), past, time.Now()); err == nil {
		t.Errorf("SessionValid(past expiry) = nil, want error")
	}
	// Unknown expiry is treated as long-lived.
	unknown := &Tokens{AccessToken: "x"}
	if err := p.SessionValid(context.Background(), unknown, time.Now()); err != nil {
		t.Errorf("SessionValid(unknown expiry) = %v, want nil", err)
	}
}
