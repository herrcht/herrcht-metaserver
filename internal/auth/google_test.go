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
// JWKS, and token endpoints served from httptest. Provider tokens are used
// only in-flight during the callback, so no refresh or revocation endpoint
// is modeled.
type fakeGoogleServer struct {
	server        *httptest.Server
	key           *rsa.PrivateKey
	kid           string
	nonce         string // nonce embedded in issued id_tokens
	emailVerified *bool
	expiresIn     int

	exchangeCount int
	lastVerifier  string
	lastClientID  string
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
		fg.exchangeCount++
		fg.lastVerifier = r.FormValue("code_verifier")
		if r.FormValue("client_secret") != "fake-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSONTest(w, map[string]string{"error": "invalid_client"})
			return
		}
		fg.issueToken(w, r, clientID)
	})
	fg.server = httptest.NewServer(mux)
	t.Cleanup(fg.server.Close)
	return fg
}

// issueToken mints an id_token-bearing response for the fake provider.
func (fg *fakeGoogleServer) issueToken(w http.ResponseWriter, r *http.Request, clientID string) {
	claims := map[string]any{
		"iss":   "http://" + r.Host,
		"aud":   clientID,
		"sub":   "google-sub-123",
		"exp":   time.Now().Add(time.Duration(fg.expiresIn) * time.Second).Unix(),
		"iat":   time.Now().Unix(),
		"name":  "Ada Lovelace",
		"email": "ada@example.com",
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
		fg.server.Client(), time.Now, fg.discoveryURL())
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
	// Provider refresh tokens are never stored, so no offline access is
	// requested.
	if q.Get("access_type") != "" {
		t.Errorf("auth URL access_type = %q, want it absent (provider tokens are not persisted)", q.Get("access_type"))
	}
}

func TestGoogleExchangeCodeSuccess(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.nonce = "nonce-xyz"
	p := fg.newProvider(t, "client-123")

	profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "nonce-xyz")
	if err != nil {
		t.Fatalf("ExchangeCode() returned error: %v", err)
	}
	if profile.ProviderUserID != "google-sub-123" {
		t.Errorf("ProviderUserID = %q", profile.ProviderUserID)
	}
	if profile.DisplayName != "Ada Lovelace" {
		t.Errorf("DisplayName = %q", profile.DisplayName)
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

			profile, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "nonce-xyz")
			if !errors.Is(err, ErrUnverified) {
				t.Fatalf("ExchangeCode() = %v, want ErrUnverified", err)
			}
			if profile != nil {
				t.Errorf("ExchangeCode() returned a profile for an unverified account, want nil")
			}
		})
	}
}

func TestGoogleExchangeCodeRejectsNonceMismatch(t *testing.T) {
	fg := newFakeGoogle(t, "client-123")
	fg.nonce = "issuer-issued-nonce"
	p := fg.newProvider(t, "client-123")

	_, err := p.ExchangeCode(context.Background(), "code-abc", "verifier-abc", "expected-nonce")
	if err == nil {
		t.Fatalf("ExchangeCode() = nil, want nonce validation error")
	}
	if errors.Is(err, ErrUnverified) {
		t.Errorf("nonce mismatch reported as ErrUnverified, want a validation error")
	}
}
