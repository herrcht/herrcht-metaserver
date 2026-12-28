package http

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

// fakeOIDC is a compact Google-OIDC stand-in for HTTP integration tests:
// discovery, JWKS, token, and revocation endpoints served from httptest.
type fakeOIDC struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string

	mu            sync.Mutex
	nonce         string
	emailVerified *bool
	expiresIn     int

	refreshStatus int
	refreshCount  int
	revokedTokens []string
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test RSA key: %v", err)
	}
	f := &fakeOIDC{key: key, kid: "http-test-kid", emailVerified: boolPtr(true), expiresIn: 3600}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		f.writeJSON(w, map[string]string{
			"issuer":                 base,
			"authorization_endpoint": base + "/authorize",
			"token_endpoint":         base + "/token",
			"jwks_uri":               base + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(f.key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes())
		f.writeJSON(w, map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA", "kid": f.kid, "use": "sig", "alg": "RS256",
				"n": n, "e": e,
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		refresh := r.FormValue("grant_type") == "refresh_token"
		refreshStatus := f.refreshStatus
		f.mu.Unlock()
		if refresh {
			f.mu.Lock()
			f.refreshCount++
			f.mu.Unlock()
			if refreshStatus != 0 {
				w.WriteHeader(refreshStatus)
				f.writeJSON(w, map[string]string{"error": "invalid_grant"})
				return
			}
		}
		f.issueToken(w, r)
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.revokedTokens = append(f.revokedTokens, r.FormValue("token"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeOIDC) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeOIDC) setNonce(nonce string) {
	f.mu.Lock()
	f.nonce = nonce
	f.mu.Unlock()
}

func (f *fakeOIDC) setEmailVerified(verified *bool) {
	f.mu.Lock()
	f.emailVerified = verified
	f.mu.Unlock()
}

func (f *fakeOIDC) setExpiresIn(seconds int) {
	f.mu.Lock()
	f.expiresIn = seconds
	f.mu.Unlock()
}

func (f *fakeOIDC) issuedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.revokedTokens...)
}

// issueToken mints an id_token-bearing response with the configured
// nonce, verification status, and expiry.
func (f *fakeOIDC) issueToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	nonce := f.nonce
	verified := f.emailVerified
	expiresIn := f.expiresIn
	f.mu.Unlock()

	now := time.Now()
	claims := map[string]any{
		"iss":     "http://" + r.Host,
		"aud":     "http-test-client",
		"sub":     "http-test-sub",
		"exp":     now.Add(time.Duration(expiresIn) * time.Second).Unix(),
		"iat":     now.Unix(),
		"name":    "Ada Lovelace",
		"picture": "https://example.com/avatar.png",
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if verified != nil {
		claims["email_verified"] = *verified
	}

	header := map[string]any{"alg": "RS256", "kid": f.kid, "typ": "JWT"}
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." +
		base64.RawURLEncoding.EncodeToString(pBytes)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		http.Error(w, "sign failure", http.StatusInternalServerError)
		return
	}
	idToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)

	f.writeJSON(w, map[string]any{
		"access_token":  "http-test-access-token",
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"refresh_token": "http-test-refresh-token",
		"id_token":      idToken,
	})
}

func boolPtr(b bool) *bool { return &b }

// newAuthTestRouter builds a router wired to a real SQLite database and an
// auth service pointed at the fake OIDC provider.
func newAuthTestRouter(t *testing.T, f *fakeOIDC, expiresIn int) (http.Handler, *storage.DB) {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if expiresIn != 0 {
		f.setExpiresIn(expiresIn)
	}
	svc, err := auth.NewService(auth.Config{
		GoogleClientID:     "http-test-client",
		GoogleClientSecret: "http-test-secret",
		PublicBaseURL:      "http://localhost:8080",
		CookieSecret:       "http-integration-test-cookie-secret",
		CookieSameSite:     "Lax",
		GoogleDiscoveryURL: f.server.URL + "/.well-known/openid-configuration",
		GoogleRevokeURL:    f.server.URL + "/revoke",
	}, storage.NewUserRepository(db), testLogger())
	if err != nil {
		t.Fatalf("auth.NewService() returned error: %v", err)
	}
	cfg := testConfig()
	return NewRouter(cfg, testLogger(), db, svc), db
}

// performGoogleLogin runs the full browser flow (login redirect + callback)
// against the fake provider and returns the callback response recorder.
func performGoogleLogin(t *testing.T, handler http.Handler, f *fakeOIDC, returnTo string) *httptest.ResponseRecorder {
	t.Helper()

	// Step 1: the browser hits the login endpoint and is redirected.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login?return_to="+url.QueryEscape(returnTo), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("login status = %d, want %d", rec.Code, http.StatusFound)
	}
	location := rec.Result().Header.Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse authorize URL %q: %v", location, err)
	}
	query := parsed.Query()
	if query.Get("state") == "" || query.Get("nonce") == "" {
		t.Fatalf("authorize URL missing state/nonce: %q", location)
	}
	// The fake provider embeds the nonce captured from the authorize URL.
	f.setNonce(query.Get("nonce"))

	txCookie := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)
	if txCookie == nil {
		t.Fatalf("login response did not set the transaction cookie")
	}

	// Step 2: the provider redirects back to the callback.
	callback := httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/google/callback?code=code-abc&state="+url.QueryEscape(query.Get("state")), nil)
	callback.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, callback)
	return cbRec
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestLoginEndpointRedirectsToProvider(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login?return_to=%2Fservers", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	location := rec.Result().Header.Get("Location")
	if !strings.HasPrefix(location, f.server.URL+"/authorize") {
		t.Errorf("Location = %q, want the fake provider authorize endpoint", location)
	}
	q, _ := url.Parse(location)
	for key := range map[string]string{
		"client_id":             "http-test-client",
		"redirect_uri":          "http://localhost:8080/api/v1/auth/google/callback",
		"response_type":         "code",
		"code_challenge_method": "S256",
		"access_type":           "offline",
	} {
		if q.Query().Get(key) == "" {
			t.Errorf("authorize URL missing %s", key)
		}
	}
	tx := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)
	if tx == nil {
		t.Fatalf("transaction cookie not set")
	}
	if !tx.HttpOnly {
		t.Errorf("transaction cookie is not HttpOnly")
	}
	if tx.MaxAge <= 0 || tx.MaxAge > 600 {
		t.Errorf("transaction cookie MaxAge = %d, want a short-lived positive value", tx.MaxAge)
	}
}

func TestLoginEndpointUnknownProvider(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestLoginEndpointRejectsOpenRedirect(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	for _, returnTo := range []string{"https://evil.example.com", "//evil.example.com", "/\\evil.example.com"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login?return_to="+url.QueryEscape(returnTo), nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("return_to=%q: status = %d, want %d", returnTo, rec.Code, http.StatusBadRequest)
		}
	}
}

func TestLoginEndpointUnconfiguredProvider(t *testing.T) {
	// A router whose service has only Discord configured answers 501 for
	// Google.
	db, err := storage.Open(context.Background(), storage.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc, err := auth.NewService(auth.Config{
		CookieSecret: "unconfigured-test-secret-value-32bytes!!",
	}, storage.NewUserRepository(db), testLogger())
	if err != nil {
		t.Fatalf("auth.NewService() returned error: %v", err)
	}
	handler := NewRouter(testConfig(), testLogger(), db, svc)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotImplemented {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotImplemented)
	}
}

func TestCallbackSuccessIssuesEncryptedCookies(t *testing.T) {
	f := newFakeOIDC(t)
	handler, db := newAuthTestRouter(t, f, 0)

	rec := performGoogleLogin(t, handler, f, "/servers")

	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/servers" {
		t.Errorf("Location = %q, want /servers", got)
	}
	cookies := rec.Result().Cookies()
	session := findCookie(t, cookies, auth.SessionCookieName)
	if session == nil {
		t.Fatalf("session cookie not set")
	}
	if !session.HttpOnly {
		t.Errorf("session cookie is not HttpOnly")
	}
	if session.MaxAge <= 0 {
		t.Errorf("session cookie MaxAge = %d, want positive", session.MaxAge)
	}
	csrf := findCookie(t, cookies, auth.CSRFCookieName)
	if csrf == nil {
		t.Fatalf("CSRF cookie not set")
	}
	if csrf.HttpOnly {
		t.Errorf("CSRF cookie must be readable by the web UI (not HttpOnly)")
	}
	if csrf.Value == "" {
		t.Errorf("CSRF cookie value is empty")
	}
	// The transaction cookie must be cleared.
	cleared := findCookie(t, cookies, auth.TxCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("transaction cookie was not cleared: %+v", cleared)
	}
	// The minimal user profile must exist in the database.
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 1 {
		t.Errorf("users = %d, want 1", count)
	}
	var providerUserID, displayName string
	var avatar *string
	if err := db.QueryRow(`SELECT provider_user_id, display_name, avatar_url FROM users`).
		Scan(&providerUserID, &displayName, &avatar); err != nil {
		t.Fatalf("query user: %v", err)
	}
	if providerUserID != "http-test-sub" || displayName != "Ada Lovelace" {
		t.Errorf("user = (%q, %q)", providerUserID, displayName)
	}
	if avatar == nil || *avatar != "https://example.com/avatar.png" {
		t.Errorf("avatar = %v, want the provider picture", avatar)
	}
}

func TestCallbackStateMismatch(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	// Start the flow to obtain a transaction cookie...
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	txCookie := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)

	// ...but answer the callback with a forged state.
	callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?code=code-abc&state=forged", nil)
	callback.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, callback)

	if cbRec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", cbRec.Code, http.StatusBadRequest)
	}
	if ct := cbRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want problem+json", ct)
	}
	if findCookie(t, cbRec.Result().Cookies(), auth.SessionCookieName) != nil {
		t.Errorf("state mismatch issued a session cookie")
	}
}

func TestCallbackMissingTransaction(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?code=code-abc&state=whatever", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, callback)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestCallbackRejectsUnverifiedAccount(t *testing.T) {
	f := newFakeOIDC(t)
	f.setEmailVerified(boolPtr(false))
	handler, db := newAuthTestRouter(t, f, 0)

	rec := performGoogleLogin(t, handler, f, "/servers")

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/login?error=unverified_account" {
		t.Errorf("Location = %q, want /login?error=unverified_account", got)
	}
	cookies := rec.Result().Cookies()
	if findCookie(t, cookies, auth.SessionCookieName) != nil {
		t.Errorf("unverified account received a session cookie")
	}
	if findCookie(t, cookies, auth.CSRFCookieName) != nil {
		t.Errorf("unverified account received a CSRF cookie")
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 0 {
		t.Errorf("unverified account created %d users, want 0", count)
	}
}

func TestCallbackProviderDenial(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	// Start the flow to obtain a transaction cookie...
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	txCookie := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)

	// ...the provider reports the user denied access.
	callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?error=access_denied", nil)
	callback.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	handler.ServeHTTP(cbRec, callback)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", cbRec.Code, http.StatusFound)
	}
	if got := cbRec.Result().Header.Get("Location"); got != "/login?error=access_denied" {
		t.Errorf("Location = %q, want /login?error=access_denied", got)
	}
}

func TestMeRequiresAuthentication(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want problem+json", ct)
	}
}

func TestMeReturnsMinimalProfile(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	rec := performGoogleLogin(t, handler, f, "/")
	cookies := rec.Result().Cookies()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		ID          int64   `json:"id"`
		Provider    string  `json:"provider"`
		DisplayName string  `json:"display_name"`
		AvatarURL   *string `json:"avatar_url"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.ID == 0 {
		t.Errorf("id = %d, want a generated internal ID", body.ID)
	}
	if body.Provider != "google" {
		t.Errorf("provider = %q, want google", body.Provider)
	}
	if body.DisplayName != "Ada Lovelace" {
		t.Errorf("display_name = %q", body.DisplayName)
	}
	if body.AvatarURL == nil || *body.AvatarURL != "https://example.com/avatar.png" {
		t.Errorf("avatar_url = %v", body.AvatarURL)
	}
	// The response must never expose tokens.
	for _, forbidden := range []string{"access_token", "refresh_token", "id_token", "http-test-refresh-token"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Errorf("/me response exposes %q", forbidden)
		}
	}
}

func TestMeRefreshesExpiringToken(t *testing.T) {
	f := newFakeOIDC(t)
	// Tokens expire in 1 second: inside the refresh margin, so the first
	// authenticated request must refresh transparently.
	handler, _ := newAuthTestRouter(t, f, 1)

	rec := performGoogleLogin(t, handler, f, "/")
	session := findCookie(t, rec.Result().Cookies(), auth.SessionCookieName)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(session)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	// The session cookie must have been rotated with fresh tokens.
	rotated := findCookie(t, rec.Result().Cookies(), auth.SessionCookieName)
	if rotated == nil {
		t.Fatalf("session cookie was not rotated after refresh")
	}
	if rotated.Value == session.Value {
		t.Errorf("rotated cookie equals the original; tokens were not refreshed")
	}
	f.mu.Lock()
	refreshCount := f.refreshCount
	f.mu.Unlock()
	if refreshCount != 1 {
		t.Errorf("refresh calls = %d, want 1", refreshCount)
	}
}

func TestMeRevokedSessionIsCleared(t *testing.T) {
	f := newFakeOIDC(t)
	// Expired tokens plus a failing refresh endpoint simulate a grant
	// revoked at the provider.
	handler, _ := newAuthTestRouter(t, f, 1)
	f.mu.Lock()
	f.refreshStatus = http.StatusBadRequest
	f.mu.Unlock()

	rec := performGoogleLogin(t, handler, f, "/")
	session := findCookie(t, rec.Result().Cookies(), auth.SessionCookieName)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(session)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	// The stale session and CSRF cookies must be cleared.
	cookies := rec.Result().Cookies()
	clearedSession := findCookie(t, cookies, auth.SessionCookieName)
	if clearedSession == nil || clearedSession.MaxAge >= 0 {
		t.Errorf("session cookie was not cleared: %+v", clearedSession)
	}
	clearedCSRF := findCookie(t, cookies, auth.CSRFCookieName)
	if clearedCSRF == nil || clearedCSRF.MaxAge >= 0 {
		t.Errorf("CSRF cookie was not cleared: %+v", clearedCSRF)
	}
}

func TestLogoutRequiresCSRF(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	rec := performGoogleLogin(t, handler, f, "/")
	cookies := rec.Result().Cookies()

	// No Origin, no Referer, no double-submit token: rejected.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("logout without CSRF material = %d, want %d", rec.Code, http.StatusForbidden)
	}

	// Unlisted origin: rejected.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("logout with unlisted origin = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestLogoutWithAllowedOrigin(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	rec := performGoogleLogin(t, handler, f, "/")
	cookies := rec.Result().Cookies()

	// The service's own origin is allowlisted via PUBLIC_BASE_URL.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Host = "localhost:8080"
	req.Header.Set("Origin", "http://localhost:8080")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	// Best-effort revocation must have reached the provider.
	if revoked := f.issuedTokens(); len(revoked) != 1 || revoked[0] != "http-test-access-token" {
		t.Errorf("revoked tokens = %v, want [http-test-access-token]", revoked)
	}
	// All auth cookies must be cleared.
	cleared := rec.Result().Cookies()
	for _, name := range []string{auth.SessionCookieName, auth.CSRFCookieName} {
		cookie := findCookie(t, cleared, name)
		if cookie == nil || cookie.MaxAge >= 0 {
			t.Errorf("cookie %q was not cleared: %+v", name, cookie)
		}
	}
}

func TestLogoutWithDoubleSubmitToken(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	rec := performGoogleLogin(t, handler, f, "/")
	cookies := rec.Result().Cookies()
	csrf := findCookie(t, cookies, auth.CSRFCookieName)
	if csrf == nil {
		t.Fatalf("CSRF cookie not set after login")
	}

	// Non-browser client: no Origin/Referer, but a matching double-submit
	// token in the header.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	req.Header.Set("X-CSRF-Token", csrf.Value)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Errorf("logout with matching double-submit = %d, want %d", rec.Code, http.StatusNoContent)
	}
}
