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
	"github.com/herrcht/herrcht-metaserver/internal/domain"
	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

// fakeOIDC is a compact Google-OIDC stand-in for HTTP integration tests:
// discovery, JWKS, and token endpoints served from httptest. Provider
// tokens are used only in-flight during the callback, so no refresh or
// revocation endpoint is modeled.
type fakeOIDC struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string

	mu            sync.Mutex
	nonce         string
	emailVerified *bool
	expiresIn     int
	subject       string

	exchangeCount int
	lastVerifier  string
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test RSA key: %v", err)
	}
	f := &fakeOIDC{key: key, kid: "http-test-kid", emailVerified: boolPtr(true), expiresIn: 3600, subject: "http-test-sub"}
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
		f.exchangeCount++
		f.lastVerifier = r.FormValue("code_verifier")
		f.mu.Unlock()
		f.issueToken(w, r)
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

// setSubject overrides the provider subject ID returned in id_tokens,
// allowing tests to register distinct accounts through the same fake.
func (f *fakeOIDC) setSubject(subject string) {
	f.mu.Lock()
	f.subject = subject
	f.mu.Unlock()
}

// issueToken mints an id_token-bearing response with the configured
// nonce, verification status, and expiry.
func (f *fakeOIDC) issueToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	nonce := f.nonce
	verified := f.emailVerified
	expiresIn := f.expiresIn
	subject := f.subject
	f.mu.Unlock()

	now := time.Now()
	claims := map[string]any{
		"iss":  "http://" + r.Host,
		"aud":  "http-test-client",
		"sub":  subject,
		"exp":  now.Add(time.Duration(expiresIn) * time.Second).Unix(),
		"iat":  now.Unix(),
		"name": "Ada Lovelace",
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

// fakeDiscordAPI stands in for the Discord OAuth2 API in HTTP tests.
type fakeDiscordAPI struct {
	server   *httptest.Server
	mu       sync.Mutex
	verified *bool
	// subject is the provider user ID returned by GET /users/@me.
	subject string
}

func newFakeDiscordAPI(t *testing.T) *fakeDiscordAPI {
	t.Helper()
	fd := &fakeDiscordAPI{verified: boolPtr(true), subject: "discord-sub-777"}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("client_secret") != "discord-test-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"discord-access-token-1","token_type":"Bearer","expires_in":604800,"refresh_token":"discord-refresh-token-1","scope":"identify email"}`))
	})
	mux.HandleFunc("/users/@me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer discord-access-token-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fd.mu.Lock()
		verified := fd.verified
		subject := fd.subject
		fd.mu.Unlock()
		user := map[string]any{
			"id":          subject,
			"username":    "ada_low",
			"global_name": "Ada Lovelace",
		}
		if verified != nil {
			user["verified"] = *verified
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(user)
	})
	fd.server = httptest.NewServer(mux)
	t.Cleanup(fd.server.Close)
	return fd
}

func (fd *fakeDiscordAPI) setVerified(verified *bool) {
	fd.mu.Lock()
	fd.verified = verified
	fd.mu.Unlock()
}

func (fd *fakeDiscordAPI) setSubject(subject string) {
	fd.mu.Lock()
	fd.subject = subject
	fd.mu.Unlock()
}

func boolPtr(b bool) *bool { return &b }

// testRig bundles a router wired to a real SQLite database, an auth
// service pointed at the fake providers, and the fakes themselves.
type testRig struct {
	handler http.Handler
	db      *storage.DB
	svc     *auth.Service
	google  *fakeOIDC
	discord *fakeDiscordAPI
}

func newTestRig(t *testing.T) *testRig {
	t.Helper()
	return newTestRigWithAccessTTL(t, 0)
}

// newTestRigWithAccessTTL builds a rig with a custom access-token TTL
// (zero = the production default). Short TTLs drive rotation tests.
func newTestRigWithAccessTTL(t *testing.T, accessTTL time.Duration) *testRig {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	google := newFakeOIDC(t)
	discord := newFakeDiscordAPI(t)
	accounts := storage.NewAccountRepository(db)
	svc, err := auth.NewService(auth.Config{
		GoogleClientID:      "http-test-client",
		GoogleClientSecret:  "http-test-secret",
		DiscordClientID:     "discord-test-client",
		DiscordClientSecret: "discord-test-secret",
		PublicBaseURL:       "http://localhost:8080",
		CookieSecret:        "http-integration-test-cookie-secret",
		CookieSameSite:      "Lax",
		AccessTokenTTL:      accessTTL,
		GoogleDiscoveryURL:  google.server.URL + "/.well-known/openid-configuration",
		DiscordAPIBaseURL:   discord.server.URL,
	}, accounts, accounts, storage.NewRBACRepository(db), testLogger())
	if err != nil {
		t.Fatalf("auth.NewService() returned error: %v", err)
	}
	return &testRig{
		handler: NewRouter(testConfig(), testLogger(), db, svc),
		db:      db,
		svc:     svc,
		google:  google,
		discord: discord,
	}
}

// performGoogleLogin runs the full browser login flow (login redirect +
// callback) against the fake Google provider.
func performGoogleLogin(t *testing.T, rig *testRig, returnTo string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login?return_to="+url.QueryEscape(returnTo), nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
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
	rig.google.setNonce(query.Get("nonce"))

	txCookie := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)
	if txCookie == nil {
		t.Fatalf("login response did not set the transaction cookie")
	}

	callback := httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/google/callback?code=code-abc&state="+url.QueryEscape(query.Get("state")), nil)
	callback.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(cbRec, callback)
	return cbRec
}

// performDiscordLink runs the authenticated Discord link flow: it starts
// the link, extracts the state from the provider redirect, and completes
// the callback. The caller supplies the authenticated cookies.
func performDiscordLink(t *testing.T, rig *testRig, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	linkReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/discord/link", nil)
	for _, cookie := range cookies {
		linkReq.AddCookie(cookie)
	}
	linkRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(linkRec, linkReq)
	if linkRec.Code != http.StatusFound {
		t.Fatalf("link status = %d, want %d", linkRec.Code, http.StatusFound)
	}
	location := linkRec.Result().Header.Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse discord authorize URL %q: %v", location, err)
	}
	state := parsed.Query().Get("state")
	if state == "" {
		t.Fatalf("discord authorize URL missing state: %q", location)
	}
	txCookie := findCookie(t, linkRec.Result().Cookies(), auth.TxCookieName)
	if txCookie == nil {
		t.Fatalf("link response did not set the transaction cookie")
	}

	callback := httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/discord/callback?code=discord-code&state="+url.QueryEscape(state), nil)
	callback.AddCookie(txCookie)
	for _, cookie := range cookies {
		callback.AddCookie(cookie)
	}
	cbRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(cbRec, callback)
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

// sessionCookies returns the credential + CSRF cookies from a response.
func sessionCookies(t *testing.T, rec *httptest.ResponseRecorder) []*http.Cookie {
	t.Helper()
	var out []*http.Cookie
	for _, name := range []string{auth.AccessTokenCookieName, auth.RefreshTokenCookieName, auth.CSRFCookieName} {
		if cookie := findCookie(t, rec.Result().Cookies(), name); cookie != nil {
			out = append(out, cookie)
		}
	}
	return out
}

// countTable counts the rows of a table in the test database.
func countTable(t *testing.T, rig *testRig, table string) int {
	t.Helper()
	var count int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

// onlyUserID returns the single account's UUID from the test database.
func onlyUserID(t *testing.T, rig *testRig) string {
	t.Helper()
	var id string
	if err := rig.db.QueryRow(`SELECT id FROM users LIMIT 1`).Scan(&id); err != nil {
		t.Fatalf("query sole user id: %v", err)
	}
	if !domain.IsValidUserID(id) {
		t.Fatalf("user id = %q, want UUIDv4", id)
	}
	return id
}

// userIDByIdentity resolves an account UUID by provider identity.
func userIDByIdentity(t *testing.T, rig *testRig, provider, providerUserID string) string {
	t.Helper()
	var id string
	if err := rig.db.QueryRow(`SELECT user_id FROM user_identities WHERE provider = ? AND provider_user_id = ?`,
		provider, providerUserID).Scan(&id); err != nil {
		t.Fatalf("query user by identity %s/%s: %v", provider, providerUserID, err)
	}
	if !domain.IsValidUserID(id) {
		t.Fatalf("user id = %q, want UUIDv4", id)
	}
	return id
}

func TestLoginEndpointRedirectsToProvider(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login?return_to=%2Fservers", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	location := rec.Result().Header.Get("Location")
	if !strings.HasPrefix(location, rig.google.server.URL+"/authorize") {
		t.Errorf("Location = %q, want the fake provider authorize endpoint", location)
	}
	q, _ := url.Parse(location)
	for key := range map[string]string{
		"client_id":             "http-test-client",
		"redirect_uri":          "http://localhost:8080/api/v1/auth/google/callback",
		"response_type":         "code",
		"code_challenge_method": "S256",
	} {
		if q.Query().Get(key) == "" {
			t.Errorf("authorize URL missing %s", key)
		}
	}
	// Provider refresh tokens are never persisted, so offline access is
	// not requested.
	if q.Query().Get("access_type") != "" {
		t.Errorf("authorize URL requests access_type=%q, want it absent", q.Query().Get("access_type"))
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
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/login", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestLoginEndpointRejectsOpenRedirect(t *testing.T) {
	rig := newTestRig(t)

	for _, returnTo := range []string{"https://evil.example.com", "//evil.example.com", "/\\evil.example.com"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login?return_to="+url.QueryEscape(returnTo), nil)
		rec := httptest.NewRecorder()
		rig.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("return_to=%q: status = %d, want %d", returnTo, rec.Code, http.StatusBadRequest)
		}
	}
}

func TestLoginEndpointUnconfiguredProvider(t *testing.T) {
	// A router whose service has no providers at all answers 501.
	db, err := storage.Open(context.Background(), storage.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	accounts := storage.NewAccountRepository(db)
	svc, err := auth.NewService(auth.Config{
		CookieSecret: "unconfigured-test-secret-value-32bytes!!",
	}, accounts, accounts, storage.NewRBACRepository(db), testLogger())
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

func TestCallbackSuccessIssuesInternalCookies(t *testing.T) {
	rig := newTestRig(t)

	rec := performGoogleLogin(t, rig, "/servers")

	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/servers" {
		t.Errorf("Location = %q, want /servers", got)
	}
	cookies := rec.Result().Cookies()
	access := findCookie(t, cookies, auth.AccessTokenCookieName)
	if access == nil {
		t.Fatalf("access cookie not set")
	}
	if !access.HttpOnly {
		t.Errorf("access cookie is not HttpOnly")
	}
	if access.MaxAge <= 0 || access.MaxAge > 900 {
		t.Errorf("access cookie MaxAge = %d, want a short-lived positive value", access.MaxAge)
	}
	refresh := findCookie(t, cookies, auth.RefreshTokenCookieName)
	if refresh == nil {
		t.Fatalf("refresh cookie not set")
	}
	if !refresh.HttpOnly {
		t.Errorf("refresh cookie is not HttpOnly")
	}
	csrf := findCookie(t, cookies, auth.CSRFCookieName)
	if csrf == nil {
		t.Fatalf("CSRF cookie not set")
	}
	if csrf.HttpOnly {
		t.Errorf("CSRF cookie must be readable by the web UI (not HttpOnly)")
	}
	// The transaction cookie must be cleared.
	cleared := findCookie(t, cookies, auth.TxCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("transaction cookie was not cleared: %+v", cleared)
	}
	// The internal account and its first identity must exist.
	if got := countTable(t, rig, "users"); got != 1 {
		t.Errorf("users = %d, want 1", got)
	}
	if got := countTable(t, rig, "user_identities"); got != 1 {
		t.Errorf("user_identities = %d, want 1", got)
	}
	var provider, providerUserID, displayName string
	if err := rig.db.QueryRow(`SELECT provider, provider_user_id, display_name
		FROM user_identities JOIN users ON users.id = user_identities.user_id`).
		Scan(&provider, &providerUserID, &displayName); err != nil {
		t.Fatalf("query account: %v", err)
	}
	if provider != "google" || providerUserID != "http-test-sub" || displayName != "Ada Lovelace" {
		t.Errorf("account = (%q, %q, %q)", provider, providerUserID, displayName)
	}
	// A hashed refresh token row exists (never the plaintext token).
	var storedHash string
	if err := rig.db.QueryRow(`SELECT token_hash FROM refresh_tokens`).Scan(&storedHash); err != nil {
		t.Fatalf("query refresh token: %v", err)
	}
	if storedHash == refresh.Value || len(storedHash) != 64 {
		t.Errorf("refresh token hash = %q, want a SHA-256 digest of the opaque token", storedHash)
	}
	// The users table holds no provider columns or avatar URLs anymore.
	var legacyColumns int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users')
		WHERE name IN ('provider', 'provider_user_id', 'avatar_url', 'email', 'is_admin')`).Scan(&legacyColumns); err != nil {
		t.Fatalf("count legacy columns: %v", err)
	}
	if legacyColumns != 0 {
		t.Errorf("users table still carries %d forbidden columns", legacyColumns)
	}
}

func TestCallbackNewUserOnboardsOnAccountPage(t *testing.T) {
	rig := newTestRig(t)

	// A login without an explicit return_to registers the account and
	// sends it to the onboarding page.
	rec := performGoogleLogin(t, rig, "/")
	if got := rec.Result().Header.Get("Location"); got != "/account?welcome=1" {
		t.Errorf("Location = %q, want /account?welcome=1", got)
	}
}

func TestCallbackSecondLoginReusesAccount(t *testing.T) {
	rig := newTestRig(t)

	first := performGoogleLogin(t, rig, "/servers")
	second := performGoogleLogin(t, rig, "/")

	firstUserID := meUserID(t, rig, first)
	// The second login (same provider identity) reuses the account; with
	// no explicit return path an existing user goes to "/" — the onboarding
	// redirect only applies to newly registered accounts.
	if got := second.Result().Header.Get("Location"); got != "/" {
		t.Errorf("second Location = %q, want /", got)
	}
	secondUserID := meUserID(t, rig, second)
	if firstUserID != secondUserID {
		t.Errorf("second login created a new account (%s != %s)", secondUserID, firstUserID)
	}
	if got := countTable(t, rig, "users"); got != 1 {
		t.Errorf("users = %d, want 1", got)
	}
	if got := countTable(t, rig, "user_identities"); got != 1 {
		t.Errorf("user_identities = %d, want 1", got)
	}
}

// meUserID extracts the internal user ID from a /me call using the
// recorder's cookies.
func meUserID(t *testing.T, rig *testRig, loginRec *httptest.ResponseRecorder) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, cookie := range loginRec.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/me status = %d, want %d", rec.Code, http.StatusOK)
	}
	var body struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode /me body: %v", err)
	}
	return body.ID
}

func TestCallbackStateMismatch(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	txCookie := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)

	callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?code=code-abc&state=forged", nil)
	callback.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(cbRec, callback)

	if cbRec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", cbRec.Code, http.StatusBadRequest)
	}
	if ct := cbRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want problem+json", ct)
	}
	if findCookie(t, cbRec.Result().Cookies(), auth.AccessTokenCookieName) != nil {
		t.Errorf("state mismatch issued an access cookie")
	}
}

func TestCallbackMissingTransaction(t *testing.T) {
	rig := newTestRig(t)

	callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?code=code-abc&state=whatever", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, callback)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestCallbackRejectsUnverifiedAccount(t *testing.T) {
	rig := newTestRig(t)
	rig.google.setEmailVerified(boolPtr(false))

	rec := performGoogleLogin(t, rig, "/servers")

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/login?error=unverified_account" {
		t.Errorf("Location = %q, want /login?error=unverified_account", got)
	}
	cookies := rec.Result().Cookies()
	if findCookie(t, cookies, auth.AccessTokenCookieName) != nil {
		t.Errorf("unverified account received an access cookie")
	}
	if findCookie(t, cookies, auth.CSRFCookieName) != nil {
		t.Errorf("unverified account received a CSRF cookie")
	}
	if got := countTable(t, rig, "users"); got != 0 {
		t.Errorf("unverified account created %d users, want 0", got)
	}
}

func TestCallbackProviderDenial(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/login", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	txCookie := findCookie(t, rec.Result().Cookies(), auth.TxCookieName)

	callback := httptest.NewRequest(http.MethodGet, "/api/v1/auth/google/callback?error=access_denied", nil)
	callback.AddCookie(txCookie)
	cbRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(cbRec, callback)

	if cbRec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", cbRec.Code, http.StatusFound)
	}
	if got := cbRec.Result().Header.Get("Location"); got != "/login?error=access_denied" {
		t.Errorf("Location = %q, want /login?error=access_denied", got)
	}
}

func TestMeRequiresAuthentication(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want problem+json", ct)
	}
}

func TestMeReturnsAccountProfile(t *testing.T) {
	rig := newTestRig(t)

	rec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, rec)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		ID           string            `json:"id"`
		DisplayName  string            `json:"display_name"`
		AvatarConfig map[string]string `json:"avatar_config"`
		AvatarURL    string            `json:"avatar_url"`
		Linked       []string          `json:"linked_providers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if !domain.IsValidUserID(body.ID) {
		t.Errorf("id = %q, want a generated UUIDv4", body.ID)
	}
	if body.DisplayName != "Ada Lovelace" {
		t.Errorf("display_name = %q", body.DisplayName)
	}
	if body.AvatarConfig["background"] == "" || body.AvatarConfig["accent"] == "" {
		t.Errorf("avatar_config = %v, want a full catalog selection", body.AvatarConfig)
	}
	if body.AvatarURL != "/api/v1/avatars/"+body.ID {
		t.Errorf("avatar_url = %q, want the internal avatar endpoint", body.AvatarURL)
	}
	if len(body.Linked) != 1 || body.Linked[0] != "google" {
		t.Errorf("linked_providers = %v, want [google]", body.Linked)
	}
	// The response must never expose tokens.
	for _, forbidden := range []string{"access_token", "refresh_token", "id_token", "http-test-refresh-token", "discord-refresh"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Errorf("/me response exposes %q", forbidden)
		}
	}
}

func TestAccessTokenExpiryRotatesRefreshToken(t *testing.T) {
	// A one-second access TTL forces the transparent rotation path.
	rig := newTestRigWithAccessTTL(t, time.Second)

	rec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, rec)
	access := findCookie(t, cookies, auth.AccessTokenCookieName)
	refresh := findCookie(t, cookies, auth.RefreshTokenCookieName)

	// Wait past the access token expiry.
	time.Sleep(1100 * time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(access)
	req.AddCookie(refresh)
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	// Both credentials are rotated for this very request.
	newAccess := findCookie(t, rec.Result().Cookies(), auth.AccessTokenCookieName)
	newRefresh := findCookie(t, rec.Result().Cookies(), auth.RefreshTokenCookieName)
	if newAccess == nil || newAccess.Value == access.Value {
		t.Errorf("access cookie was not rotated: %+v", newAccess)
	}
	if newRefresh == nil || newRefresh.Value == refresh.Value {
		t.Errorf("refresh cookie was not rotated: %+v", newRefresh)
	}
	// The old refresh row is revoked in the database and exactly one
	// active row (the new token) exists.
	var activeCount, revokedCount int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL`).Scan(&activeCount); err != nil {
		t.Fatalf("count active refresh tokens: %v", err)
	}
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL`).Scan(&revokedCount); err != nil {
		t.Fatalf("count revoked refresh tokens: %v", err)
	}
	if activeCount != 1 {
		t.Errorf("active refresh tokens = %d, want 1", activeCount)
	}
	if revokedCount != 1 {
		t.Errorf("revoked refresh tokens = %d, want 1 (the rotated-out token)", revokedCount)
	}
}

func TestRevokedRefreshTokenIsRejected(t *testing.T) {
	rig := newTestRig(t)

	rec := performGoogleLogin(t, rig, "/")
	refresh := findCookie(t, rec.Result().Cookies(), auth.RefreshTokenCookieName)

	// Revoke the token server-side (simulating a logout on another device
	// or an account cleanup).
	if _, err := rig.db.Exec(`UPDATE refresh_tokens SET revoked_at = '2026-01-01T00:00:00.000Z'`); err != nil {
		t.Fatalf("revoke refresh token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: auth.AccessTokenCookieName, Value: "expired-or-garbage"})
	req.AddCookie(refresh)
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	// All auth cookies are cleared.
	for _, name := range []string{auth.AccessTokenCookieName, auth.RefreshTokenCookieName, auth.CSRFCookieName} {
		cookie := findCookie(t, rec.Result().Cookies(), name)
		if cookie == nil || cookie.MaxAge >= 0 {
			t.Errorf("cookie %q was not cleared: %+v", name, cookie)
		}
	}
}

func TestLogoutRequiresCSRF(t *testing.T) {
	rig := newTestRig(t)

	rec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, rec)

	// No Origin, no Referer, no double-submit token: rejected.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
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
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("logout with unlisted origin = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestLogoutWithAllowedOrigin(t *testing.T) {
	rig := newTestRig(t)

	rec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, rec)
	refresh := findCookie(t, cookies, auth.RefreshTokenCookieName)

	// The service's own origin is allowlisted via PUBLIC_BASE_URL.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Host = "localhost:8080"
	req.Header.Set("Origin", "http://localhost:8080")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	// The refresh token must be revoked in the database.
	var revoked int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL`).Scan(&revoked); err != nil {
		t.Fatalf("count revoked tokens: %v", err)
	}
	if revoked != 1 {
		t.Errorf("revoked refresh tokens = %d, want 1", revoked)
	}
	// All auth cookies must be cleared.
	cleared := rec.Result().Cookies()
	for _, name := range []string{auth.AccessTokenCookieName, auth.RefreshTokenCookieName, auth.CSRFCookieName} {
		cookie := findCookie(t, cleared, name)
		if cookie == nil || cookie.MaxAge >= 0 {
			t.Errorf("cookie %q was not cleared: %+v", name, cookie)
		}
	}
	// Replaying the old refresh token now fails.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(refresh)
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("replayed refresh token after logout = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestLogoutWithDoubleSubmitToken(t *testing.T) {
	rig := newTestRig(t)

	rec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, rec)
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
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Errorf("logout with matching double-submit = %d, want %d", rec.Code, http.StatusNoContent)
	}
}
