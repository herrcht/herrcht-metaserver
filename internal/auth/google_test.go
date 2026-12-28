package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// fakeGoogleServer is a self-contained OIDC provider stand-in: discovery,
// JWKS, token, and revocation endpoints served from httptest.
type fakeGoogleServer struct {
	server        *httptest.Server
	key           *rsa.PrivateKey
	kid           string
	nonce         string // nonce embedded in issued id_tokens
	emailVerified *bool
	expiresIn     int

	refreshStatus int    // non-200 status for refresh grants (0 = success)
	refreshError  string // OAuth error field for failed refreshes

	exchangeCount int
	refreshCount  int
	lastVerifier  string
	lastClientID  string
	revokedTokens []string
}

func newFakeGoogle(t *testing.T, clientID string) *fakeGoogleServer {
	t.Helper()
	fg := &fakeGoogleServer{
		key:           sharedTestKey(t),
		kid:           "fake-google-kid",
		emailVerified: boolPtr(true),
		expiresIn:     3600,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		writeJSONTest(w, map[string]string{
			"issuer":                 base,
			"authorization_endpoint": base + "/authorize",
			"token_endpoint":         base + "/token",
			"jwks_uri":               base + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(fg.key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(fg.key.E)).Bytes())
		writeJSONTest(w, map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA", "kid": fg.kid, "use": "sig", "alg": "RS256",
				"n": n, "e": e,
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		fg.lastClientID = r.FormValue("client_id")
		if r.FormValue("grant_type") == "refresh_token" {
			fg.refreshCount++
			if fg.refreshStatus != 0 {
				w.WriteHeader(fg.refreshStatus)
				writeJSONTest(w, map[string]string{
					"error": fg.refreshError,
				})
				return
			}
			fg.issueToken(w, r, clientID)
			return
		}
		fg.exchangeCount++
		fg.lastVerifier = r.FormValue("code_verifier")
		if r.FormValue("client_secret") != "fake-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSONTest(w, map[string]string{"error": "invalid_client"})
			return
		}
		fg.issueToken(w, r, clientID)
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		fg.revokedTokens = append(fg.revokedTokens, r.URL.Query().Get("token"))
		w.WriteHeader(http.StatusOK)
	})
	fg.server = httptest.NewServer(mux)
	t.Cleanup(fg.server.Close)
	return fg
}

// issueToken mints an id_token-bearing response for the fake provider.
func (fg *fakeGoogleServer) issueToken(w http.ResponseWriter, r *http.Request, clientID string) {
	claims := map[string]any{
		"iss":     "http://" + r.Host,
		"aud":     clientID,
		"sub":     "google-sub-123",
		"exp":     time.Now().Add(time.Duration(fg.expiresIn) * time.Second).Unix(),
		"iat":     time.Now().Unix(),
		"name":    "Ada Lovelace",
		"picture": "https://example.com/avatar.png",
		"email":   "ada@example.com",
	}
	if fg.nonce != "" {
		claims["nonce"] = fg.nonce
	}
	if fg.emailVerified != nil {
		claims["email_verified"] = *fg.emailVerified
	}
	token, err := signIDToken(fg.key, fg.kid, claims, "")
	if err != nil {
		http.Error(w, "sign failure", http.StatusInternalServerError)
		return
	}
	writeJSONTest(w, map[string]any{
		"access_token":  "fake-access-token",
		"token_type":    "Bearer",
		"expires_in":    fg.expiresIn,
		"refresh_token": "fake-refresh-token",
		"id_token":      token,
	})
}

func (fg *fakeGoogleServer) discoveryURL() string {
	return fg.server.URL + "/.well-known/openid-configuration"
}

func (fg *fakeGoogleServer) newProvider(t *testing.T, clientID string) *googleProvider {
	t.Helper()
	return newGoogleProvider(clientID, "fake-secret", "https://meta.example.com",
		fg.server.Client(), time.Now, fg.discoveryURL(), fg.server.URL+"/revoke")
}

func writeJSONTest(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestGoogleAuthCodeURLParameters(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	p := fg.newProvider(t, "client-123")

	authURL, err := p.AuthCodeURL("state-xyz", "nonce-xyz", "challenge-xyz")
	if err != nil {
		t.Fatalf("AuthCodeURL() returned error: %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse auth URL: %v", err)
	}
	q := parsed.Query()
	checks := map[string]string{
		"client_id":             "client-123",
		"redirect_uri":          "https://meta.example.com/api/v1/auth/google/callback",
		"response_type":         "code",
		"state":                 "state-xyz",
		"nonce":                 "nonce-xyz",
		"code_challenge":        "challenge-xyz",
		"code_challenge_method": "S256",
		"access_type":           "offline",
		"prompt":                "consent",
	}
	for key, want := range checks {
		if got := q.Get(key); got != want {
			t.Errorf("auth URL %s = %q, want %q", key, got, want)
		}
	}
	if scope := q.Get("scope"); scope == "" {
		t.Errorf("auth URL scope is empty")
	}
}

func TestGoogleExchangeCodeSuccess(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.nonce = "nonce-xyz"
	p := fg.newProvider(t, "client-123")

	tokens, profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "nonce-xyz")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if tokens.AccessToken != "fake-access-token" {
		t.Errorf("AccessToken = %q", tokens.AccessToken)
	}
	if tokens.IDToken == "" {
		t.Errorf("IDToken is empty")
	}
	if tokens.RefreshToken != "fake-refresh-token" {
		t.Errorf("RefreshToken = %q", tokens.RefreshToken)
	}
	if tokens.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt is zero, want now + expires_in")
	}
	if profile.ProviderUserID != "google-sub-123" {
		t.Errorf("ProviderUserID = %q", profile.ProviderUserID)
	}
	if profile.DisplayName != "Ada Lovelace" {
		t.Errorf("DisplayName = %q", profile.DisplayName)
	}
	if profile.AvatarURL != "https://example.com/avatar.png" {
		t.Errorf("AvatarURL = %q", profile.AvatarURL)
	}
	if !profile.Verified {
		t.Errorf("Verified = false, want true")
	}
	if fg.exchangeCount != 1 {
		t.Errorf("token endpoint calls = %d, want 1", fg.exchangeCount)
	}
	if fg.lastVerifier != "verifier-abc" {
		t.Errorf("code_verifier sent = %q, want verifier-abc", fg.lastVerifier)
	}
	if fg.lastClientID != "client-123" {
		t.Errorf("client_id sent = %q", fg.lastClientID)
	}
}

func TestGoogleExchangeCodeRejectsUnverified(t *testing.T) {
	for name, verified := range map[string]*bool{
		"email_verified false":   boolPtr(false),
		"email_verified missing": nil,
	} {
		t.Run(name, func(t *testing.T) {
			fg := newFakeGoogle(t, "client-123")
			fg.nonce = "nonce-xyz"
			fg.emailVerified = verified
			p := fg.newProvider(t, "client-123")

			tokens, profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "nonce-xyz")
			if !errors.Is(err, ErrUnverified) {
				t.Fatalf("ExchangeCode() = %v, want ErrUnverified", err)
			}
			if tokens != nil || profile != nil {
				t.Errorf("ExchangeCode() returned tokens/profile for unverified account, want nil")
			}
		})
	}
}

func TestGoogleExchangeCodeRejectsNonceMismatch(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.nonce = "issuer-issued-nonce"
	p := fg.newProvider(t, "client-123")

	_, _, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "expected-nonce")
	if err == nil {
		t.Fatalf("ExchangeCode() = nil, want nonce validation error")
	}
	if errors.Is(err, ErrUnverified) {
		t.Errorf("nonce mismatch reported as ErrUnverified, want a validation error")
	}
}

func TestGoogleRefreshSuccess(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.nonce = ""
	p := fg.newProvider(t, "client-123")

	tokens, err := p.Refresh(context.Background(), "old-refresh-token")
	if err != nil {
		t.Fatalf("Refresh() returned error: %v", err)
	}
	if tokens.AccessToken != "fake-access-token" {
		t.Errorf("AccessToken = %q", tokens.AccessToken)
	}
	if tokens.RefreshToken != "fake-refresh-token" {
		t.Errorf("RefreshToken = %q, want the reissued token", tokens.RefreshToken)
	}
	if fg.refreshCount != 1 {
		t.Errorf("refresh calls = %d, want 1", fg.refreshCount)
	}
}

func TestGoogleRefreshRevoked(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.refreshStatus = http.StatusBadRequest
	fg.refreshError = "invalid_grant"
	p := fg.newProvider(t, "client-123")

	_, err := p.Refresh(context.Background(), "revoked-refresh-token")
	if !errors.Is(err, ErrUpstream) {
		t.Errorf("Refresh(revoked) = %v, want ErrUpstream-wrapped error", err)
	}
}

func TestGoogleRevoke(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	p := fg.newProvider(t, "client-123")

	if err := p.Revoke(context.Background(), "token-to-revoke"); err != nil {
		t.Fatalf("Revoke() returned error: %v", err)
	}
	if len(fg.revokedTokens) != 1 || fg.revokedTokens[0] != "token-to-revoke" {
		t.Errorf("revoked tokens = %v, want [token-to-revoke]", fg.revokedTokens)
	}
	// Empty tokens are a no-op.
	if err := p.Revoke(context.Background(), ""); err != nil {
		t.Errorf("Revoke(\"\") = %v, want nil", err)
	}
}

func TestGoogleSessionValid(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.nonce = ""
	p := fg.newProvider(t, "client-123")

	// Mint a valid id_token through the token endpoint.
	tokens, _, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if err := p.SessionValid(context.Background(), tokens, time.Now()); err != nil {
		t.Errorf("SessionValid(fresh tokens) = %v, want nil", err)
	}

	// An id_token minted with a past expiry must fail validation. Build
	// it locally: ExchangeCode itself rejects already-expired tokens.
	expiredClaims := map[string]any{
		"iss": fg.server.URL,
		"aud": "client-123",
		"sub": "google-sub-123",
		"exp": time.Now().Add(-time.Hour).Unix(),
		"iat": time.Now().Add(-2 * time.Hour).Unix(),
	}
	expiredToken, err := signIDToken(fg.key, fg.kid, expiredClaims, "")
	if err != nil {
		t.Fatalf("signIDToken() returned error: %v", err)
	}
	expiredTokens := &Tokens{IDToken: expiredToken, ExpiresAt: time.Now().Add(-time.Hour)}
	if err := p.SessionValid(context.Background(), expiredTokens, time.Now()); err == nil {
		t.Errorf("SessionValid(expired id_token) = nil, want error")
	}
}
