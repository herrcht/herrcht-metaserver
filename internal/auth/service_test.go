package auth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

const testCookieSecret = "unit-test-cookie-secret-value-32bytes!"

// baseTestTime anchors every timestamp the tests seal into cookies so the
// fixed service clock and the payloads stay in sync regardless of when the
// suite runs.
var baseTestTime = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

// fakeProvider is a controllable provider implementation for service tests.
type fakeProvider struct {
	name string

	exchangeFn   func(code, verifier, nonce string) (*Tokens, *Profile, error)
	refreshFn    func(refreshToken string) (*Tokens, error)
	revokeFn     func(token string) error
	sessionValid func(t *Tokens, now time.Time) error

	exchangeCalls int
	refreshCalls  int
	revokedTokens []string
	lastNonce     string
}

func (f *fakeProvider) Name() string { return f.name }

func (f *fakeProvider) AuthCodeURL(state, nonce, codeChallenge string) (string, error) {
	f.lastNonce = nonce
	return "https://provider.example/authorize?state=" + state +
		"&nonce=" + nonce + "&challenge=" + codeChallenge, nil
}

func (f *fakeProvider) ExchangeCode(_ context.Context, code, verifier, nonce string) (*Tokens, *Profile, error) {
	f.exchangeCalls++
	f.lastNonce = nonce
	if f.exchangeFn != nil {
		return f.exchangeFn(code, verifier, nonce)
	}
	return &Tokens{AccessToken: "at", RefreshToken: "rt", ExpiresAt: time.Now().Add(time.Hour)},
		&Profile{ProviderUserID: "pid", DisplayName: "User", Verified: true}, nil
}

func (f *fakeProvider) Refresh(_ context.Context, refreshToken string) (*Tokens, error) {
	f.refreshCalls++
	if f.refreshFn != nil {
		return f.refreshFn(refreshToken)
	}
	return &Tokens{AccessToken: "at-new", RefreshToken: "rt-new", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *fakeProvider) Revoke(_ context.Context, token string) error {
	f.revokedTokens = append(f.revokedTokens, token)
	if f.revokeFn != nil {
		return f.revokeFn(token)
	}
	return nil
}

func (f *fakeProvider) SessionValid(_ context.Context, t *Tokens, now time.Time) error {
	if f.sessionValid != nil {
		return f.sessionValid(t, now)
	}
	if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
		return ErrUnauthenticated
	}
	return nil
}

// fakeUserStore records upserts and returns deterministic users.
type fakeUserStore struct {
	upserts []domain.User
	err     error
}

func (s *fakeUserStore) UpsertUser(_ context.Context, provider, providerUserID, displayName, avatarURL string) (*domain.User, error) {
	if s.err != nil {
		return nil, s.err
	}
	user := domain.User{
		ID:             7,
		Provider:       provider,
		ProviderUserID: providerUserID,
		DisplayName:    displayName,
		AvatarURL:      avatarURL,
	}
	s.upserts = append(s.upserts, user)
	return &user, nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestService builds a service with the given providers and a fixed
// clock.
func newTestService(t *testing.T, providers map[string]provider, users UserStore, refreshInterval time.Duration, clock *testClock) *Service {
	t.Helper()
	if clock == nil {
		clock = newTestClock(baseTestTime)
	}
	svc, err := newServiceWithProviders(providers, users, testCookieSecret, refreshInterval, clock.Now, discardLogger())
	if err != nil {
		t.Fatalf("newServiceWithProviders() returned error: %v", err)
	}
	return svc
}

// beginLogin performs BeginLogin and returns the transaction cookie.
func beginLogin(t *testing.T, svc *Service, providerName, returnTo string) *http.Cookie {
	t.Helper()
	_, cookie, err := svc.BeginLogin(context.Background(), providerName, returnTo)
	if err != nil {
		t.Fatalf("BeginLogin(%q) returned error: %v", providerName, err)
	}
	return cookie
}

// openTx decrypts a transaction cookie for assertions.
func openTx(t *testing.T, svc *Service, cookie *http.Cookie) LoginTx {
	t.Helper()
	var tx LoginTx
	if err := svc.sealer.Open(cookie.Value, &tx); err != nil {
		t.Fatalf("open tx cookie: %v", err)
	}
	return tx
}

func TestBeginLoginCreatesEncryptedTxCookie(t *testing.T) {
	google := &fakeProvider{name: ProviderGoogle}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	authURL, cookie, err := svc.BeginLogin(context.Background(), ProviderGoogle, "/servers?page=2")
	if err != nil {
		t.Fatalf("BeginLogin() returned error: %v", err)
	}
	if authURL == "" {
		t.Fatalf("BeginLogin() returned empty auth URL")
	}
	if cookie.Name != TxCookieName {
		t.Errorf("cookie name = %q, want %q", cookie.Name, TxCookieName)
	}
	if !cookie.HttpOnly {
		t.Errorf("transaction cookie is not HttpOnly")
	}
	if cookie.MaxAge != int(TxCookieMaxAge.Seconds()) {
		t.Errorf("cookie MaxAge = %d, want %d", cookie.MaxAge, int(TxCookieMaxAge.Seconds()))
	}

	tx := openTx(t, svc, cookie)
	if tx.Provider != ProviderGoogle {
		t.Errorf("tx.Provider = %q", tx.Provider)
	}
	if tx.State == "" {
		t.Errorf("tx.State is empty")
	}
	if err := ValidateCodeVerifier(tx.Verifier); err != nil {
		t.Errorf("tx.Verifier invalid: %v", err)
	}
	if tx.Nonce == "" {
		t.Errorf("tx.Nonce is empty for Google, want an OIDC nonce")
	}
	if tx.ReturnTo != "/servers?page=2" {
		t.Errorf("tx.ReturnTo = %q", tx.ReturnTo)
	}
	if google.lastNonce != tx.Nonce {
		t.Errorf("authorize nonce = %q, want the tx nonce", google.lastNonce)
	}
}

func TestBeginLoginDiscordHasNoNonce(t *testing.T) {
	discord := &fakeProvider{name: ProviderDiscord}
	svc := newTestService(t, map[string]provider{ProviderDiscord: discord}, &fakeUserStore{}, 0, nil)

	_, cookie, err := svc.BeginLogin(context.Background(), ProviderDiscord, "/")
	if err != nil {
		t.Fatalf("BeginLogin() returned error: %v", err)
	}
	tx := openTx(t, svc, cookie)
	if tx.Nonce != "" {
		t.Errorf("tx.Nonce = %q, want empty for Discord (nonce is OIDC-only)", tx.Nonce)
	}
}

func TestBeginLoginRejectsOpenRedirect(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)

	for _, returnTo := range []string{"https://evil.example.com", "//evil.example.com", "/\\evil.example.com"} {
		if _, _, err := svc.BeginLogin(context.Background(), ProviderGoogle, returnTo); err == nil {
			t.Errorf("BeginLogin(return_to=%q) = nil, want rejection", returnTo)
		}
	}
}

func TestBeginLoginUnknownProvider(t *testing.T) {
	svc := newTestService(t, map[string]provider{}, &fakeUserStore{}, 0, nil)
	if _, _, err := svc.BeginLogin(context.Background(), "github", "/"); !errors.Is(err, ErrUnknownProvider) {
		t.Errorf("BeginLogin(github) = %v, want ErrUnknownProvider", err)
	}
}

func TestCompleteLoginSuccess(t *testing.T) {
	google := &fakeProvider{name: ProviderGoogle}
	users := &fakeUserStore{}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, users, 0, nil)

	txCookie := beginLogin(t, svc, ProviderGoogle, "/servers")
	tx := openTx(t, svc, txCookie)

	query := url.Values{"code": {"code-abc"}, "state": {tx.State}}
	result, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, txCookie)
	if err != nil {
		t.Fatalf("CompleteLogin() returned error: %v", err)
	}
	if result.Redirect != "/servers" {
		t.Errorf("Redirect = %q, want /servers", result.Redirect)
	}
	if result.SessionCookie == nil {
		t.Fatalf("SessionCookie is nil after successful login")
	}
	if !result.SessionCookie.HttpOnly {
		t.Errorf("session cookie is not HttpOnly")
	}
	if result.CSRFCookie == nil {
		t.Fatalf("CSRFCookie is nil")
	}
	if result.CSRFCookie.HttpOnly {
		t.Errorf("CSRF cookie must be readable by the web UI (not HttpOnly)")
	}
	// The transaction cookie must be cleared.
	clearedTx := false
	for _, cookie := range result.ClearCookies {
		if cookie.Name == TxCookieName && cookie.MaxAge < 0 {
			clearedTx = true
		}
	}
	if !clearedTx {
		t.Errorf("transaction cookie was not cleared")
	}
	// The user was upserted with the minimal profile.
	if len(users.upserts) != 1 {
		t.Fatalf("upsert calls = %d, want 1", len(users.upserts))
	}
	if users.upserts[0].ProviderUserID != "pid" || users.upserts[0].DisplayName != "User" {
		t.Errorf("upserted user = %+v", users.upserts[0])
	}
	// The session cookie decrypts to the expected payload.
	var payload sessionPayload
	if err := svc.sealer.Open(result.SessionCookie.Value, &payload); err != nil {
		t.Fatalf("open session cookie: %v", err)
	}
	if payload.UserID != 7 || payload.Provider != ProviderGoogle || payload.ProviderUserID != "pid" {
		t.Errorf("session payload = %+v", payload)
	}
	if payload.AccessToken != "at" || payload.RefreshToken != "rt" {
		t.Errorf("session tokens = (%q, %q)", payload.AccessToken, payload.RefreshToken)
	}
	if google.exchangeCalls != 1 {
		t.Errorf("exchange calls = %d, want 1", google.exchangeCalls)
	}
}

func TestCompleteLoginStateMismatch(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)
	txCookie := beginLogin(t, svc, ProviderGoogle, "/")

	query := url.Values{"code": {"code-abc"}, "state": {"wrong-state"}}
	_, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, txCookie)
	if !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteLogin(wrong state) = %v, want ErrInvalidState", err)
	}
}

func TestCompleteLoginMissingTransaction(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)

	query := url.Values{"code": {"code-abc"}, "state": {"whatever"}}
	if _, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, nil); !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteLogin(no tx cookie) = %v, want ErrInvalidState", err)
	}
	// A tampered transaction cookie is rejected too.
	forged := &http.Cookie{Name: TxCookieName, Value: "forged-value"}
	if _, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, forged); !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteLogin(forged tx cookie) = %v, want ErrInvalidState", err)
	}
}

func TestCompleteLoginTxCookieExpired(t *testing.T) {
	clock := newTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, clock)
	txCookie := beginLogin(t, svc, ProviderGoogle, "/")
	tx := openTx(t, svc, txCookie)

	// Advance past the transaction cookie lifetime.
	clock.Advance(TxCookieMaxAge + time.Minute)
	query := url.Values{"code": {"code-abc"}, "state": {tx.State}}
	if _, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, txCookie); !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteLogin(expired tx) = %v, want ErrInvalidState", err)
	}
}

func TestCompleteLoginUnverifiedAccount(t *testing.T) {
	google := &fakeProvider{
		name: ProviderGoogle,
		exchangeFn: func(code, verifier, nonce string) (*Tokens, *Profile, error) {
			return nil, nil, ErrUnverified
		},
	}
	users := &fakeUserStore{}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, users, 0, nil)

	txCookie := beginLogin(t, svc, ProviderGoogle, "/servers")
	tx := openTx(t, svc, txCookie)
	query := url.Values{"code": {"code-abc"}, "state": {tx.State}}

	result, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, txCookie)
	if err != nil {
		t.Fatalf("CompleteLogin() returned error: %v", err)
	}
	if result.Redirect != "/login?error=unverified_account" {
		t.Errorf("Redirect = %q, want /login?error=unverified_account", result.Redirect)
	}
	if result.SessionCookie != nil || result.CSRFCookie != nil {
		t.Errorf("unverified login issued cookies: session=%v csrf=%v", result.SessionCookie != nil, result.CSRFCookie != nil)
	}
	if len(users.upserts) != 0 {
		t.Errorf("unverified login upserted %d users, want 0", len(users.upserts))
	}
}

func TestCompleteLoginProviderDenial(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)
	txCookie := beginLogin(t, svc, ProviderGoogle, "/servers")

	query := url.Values{"error": {"access_denied"}}
	result, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, txCookie)
	if err != nil {
		t.Fatalf("CompleteLogin() returned error: %v", err)
	}
	if result.Redirect != "/login?error=access_denied" {
		t.Errorf("Redirect = %q, want /login?error=access_denied", result.Redirect)
	}
	if result.SessionCookie != nil {
		t.Errorf("denied login issued a session cookie")
	}
}

func TestCompleteLoginDefaultsInvalidReturnTo(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)

	verifier, err := NewCodeVerifier()
	if err != nil {
		t.Fatalf("NewCodeVerifier() returned error: %v", err)
	}
	// Tamper: seal a transaction whose return path is an open redirect.
	tamperedTx := LoginTx{
		Provider:  ProviderGoogle,
		State:     "state-1",
		Verifier:  verifier,
		ReturnTo:  "https://evil.example.com",
		CreatedAt: baseTestTime.Unix(),
	}
	sealed, err := svc.sealer.Seal(tamperedTx)
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	forged := &http.Cookie{Name: TxCookieName, Value: sealed}
	query := url.Values{"code": {"code-abc"}, "state": {"state-1"}}

	result, err := svc.CompleteLogin(context.Background(), ProviderGoogle, query, forged)
	if err != nil {
		t.Fatalf("CompleteLogin() returned error: %v", err)
	}
	if result.Redirect != "/" {
		t.Errorf("Redirect = %q, want the safe default \"/\"", result.Redirect)
	}
}

// sealSession builds a session cookie directly for middleware tests.
func sealSession(t *testing.T, svc *Service, payload sessionPayload) *http.Cookie {
	t.Helper()
	value, err := svc.sealer.Seal(payload)
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	return &http.Cookie{Name: SessionCookieName, Value: value}
}

func TestAuthenticateValidSession(t *testing.T) {
	google := &fakeProvider{name: ProviderGoogle}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	cookie := sealSession(t, svc, sessionPayload{
		UserID:         7,
		Provider:       ProviderGoogle,
		ProviderUserID: "pid",
		DisplayName:    "User",
		AccessToken:    "at",
		RefreshToken:   "rt",
		ExpiresAt:      baseTestTime.Add(time.Hour).Unix(),
		IssuedAt:       baseTestTime.Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(cookie)

	session, rotated, err := svc.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("Authenticate() returned error: %v", err)
	}
	if session == nil || session.UserID != 7 || session.DisplayName != "User" {
		t.Errorf("session = %+v", session)
	}
	if rotated != nil {
		t.Errorf("rotated cookie = %v, want nil for a fresh session", rotated)
	}
	if google.refreshCalls != 0 {
		t.Errorf("refresh calls = %d, want 0", google.refreshCalls)
	}
}

func TestAuthenticateRefreshesExpiredToken(t *testing.T) {
	google := &fakeProvider{
		name: ProviderGoogle,
		sessionValid: func(tk *Tokens, now time.Time) error {
			if !tk.ExpiresAt.IsZero() && !now.Before(tk.ExpiresAt) {
				return ErrUnauthenticated
			}
			return nil
		},
	}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	cookie := sealSession(t, svc, sessionPayload{
		UserID:         7,
		Provider:       ProviderGoogle,
		ProviderUserID: "pid",
		DisplayName:    "User",
		AccessToken:    "at-old",
		RefreshToken:   "rt-old",
		ExpiresAt:      baseTestTime.Add(-time.Minute).Unix(),
		IssuedAt:       baseTestTime.Add(-2 * time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(cookie)

	session, rotated, err := svc.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("Authenticate() returned error: %v", err)
	}
	if session == nil {
		t.Fatalf("session is nil after refresh")
	}
	if rotated == nil {
		t.Fatalf("rotated cookie is nil after refresh")
	}
	if google.refreshCalls != 1 {
		t.Errorf("refresh calls = %d, want 1", google.refreshCalls)
	}
	// The rotated cookie carries the new tokens.
	var payload sessionPayload
	if err := svc.sealer.Open(rotated.Value, &payload); err != nil {
		t.Fatalf("open rotated cookie: %v", err)
	}
	if payload.AccessToken != "at-new" || payload.RefreshToken != "rt-new" {
		t.Errorf("rotated payload tokens = (%q, %q)", payload.AccessToken, payload.RefreshToken)
	}
}

func TestAuthenticateRefreshFailureClearsSession(t *testing.T) {
	// A revoked grant makes Refresh fail; the session must be dropped.
	google := &fakeProvider{
		name: ProviderGoogle,
		refreshFn: func(string) (*Tokens, error) {
			return nil, errors.New("invalid_grant: revoked")
		},
	}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	cookie := sealSession(t, svc, sessionPayload{
		UserID:       7,
		Provider:     ProviderGoogle,
		AccessToken:  "at-old",
		RefreshToken: "rt-revoked",
		ExpiresAt:    baseTestTime.Add(-time.Minute).Unix(),
		IssuedAt:     baseTestTime.Add(-2 * time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(cookie)

	session, rotated, err := svc.Authenticate(context.Background(), req)
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("Authenticate() = (%v, %v, %v), want ErrUnauthenticated", session, rotated, err)
	}
	if rotated != nil {
		t.Errorf("rotated cookie = %v, want nil on refresh failure", rotated)
	}
}

func TestAuthenticateExpiredWithoutRefreshToken(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)

	cookie := sealSession(t, svc, sessionPayload{
		UserID:      7,
		Provider:    ProviderGoogle,
		AccessToken: "at-old",
		ExpiresAt:   baseTestTime.Add(-time.Hour).Unix(),
		IssuedAt:    baseTestTime.Add(-2 * time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(cookie)

	if _, _, err := svc.Authenticate(context.Background(), req); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate() = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthenticateProactiveRefresh(t *testing.T) {
	google := &fakeProvider{name: ProviderGoogle}
	// Refresh anything older than 30 minutes proactively.
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 30*time.Minute, nil)

	cookie := sealSession(t, svc, sessionPayload{
		UserID:       7,
		Provider:     ProviderGoogle,
		AccessToken:  "at-old",
		RefreshToken: "rt",
		ExpiresAt:    baseTestTime.Add(time.Hour).Unix(), // still valid
		IssuedAt:     baseTestTime.Add(-time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(cookie)

	if _, rotated, err := svc.Authenticate(context.Background(), req); err != nil || rotated == nil {
		t.Fatalf("Authenticate() = (%v, %v), want a rotated cookie", err, rotated)
	}
	if google.refreshCalls != 1 {
		t.Errorf("refresh calls = %d, want 1 (proactive refresh)", google.refreshCalls)
	}
}

func TestAuthenticateInvalidCookie(t *testing.T) {
	svc := newTestService(t, map[string]provider{ProviderGoogle: &fakeProvider{name: ProviderGoogle}}, &fakeUserStore{}, 0, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	if _, _, err := svc.Authenticate(context.Background(), req); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate(no cookie) = %v, want ErrUnauthenticated", err)
	}

	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "garbage"})
	if _, _, err := svc.Authenticate(context.Background(), req); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate(garbage cookie) = %v, want ErrUnauthenticated", err)
	}
}

func TestLogoutRevokesAndClears(t *testing.T) {
	google := &fakeProvider{name: ProviderGoogle}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	cookie := sealSession(t, svc, sessionPayload{
		UserID:      7,
		Provider:    ProviderGoogle,
		AccessToken: "at-to-revoke",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(cookie)

	cookies, err := svc.Logout(context.Background(), req)
	if err != nil {
		t.Fatalf("Logout() returned error: %v", err)
	}
	if len(google.revokedTokens) != 1 || google.revokedTokens[0] != "at-to-revoke" {
		t.Errorf("revoked tokens = %v, want [at-to-revoke]", google.revokedTokens)
	}
	names := map[string]bool{}
	for _, cookie := range cookies {
		if cookie.MaxAge >= 0 {
			t.Errorf("cookie %q has MaxAge %d, want negative (clear)", cookie.Name, cookie.MaxAge)
		}
		names[cookie.Name] = true
	}
	if !names[SessionCookieName] || !names[CSRFCookieName] {
		t.Errorf("Logout() cookies = %v, want session and csrf cleared", names)
	}
}

func TestLogoutWithoutSessionIsIdempotent(t *testing.T) {
	google := &fakeProvider{name: ProviderGoogle}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	cookies, err := svc.Logout(context.Background(), req)
	if err != nil {
		t.Fatalf("Logout() returned error: %v", err)
	}
	if len(google.revokedTokens) != 0 {
		t.Errorf("revocation attempted without a session: %v", google.revokedTokens)
	}
	if len(cookies) == 0 {
		t.Errorf("Logout() returned no clearing cookies")
	}
}

func TestLogoutRevocationFailureIsBestEffort(t *testing.T) {
	google := &fakeProvider{
		name: ProviderGoogle,
		revokeFn: func(string) error {
			return errors.New("provider unreachable")
		},
	}
	svc := newTestService(t, map[string]provider{ProviderGoogle: google}, &fakeUserStore{}, 0, nil)

	cookie := sealSession(t, svc, sessionPayload{UserID: 7, Provider: ProviderGoogle, AccessToken: "at"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(cookie)

	cookies, err := svc.Logout(context.Background(), req)
	if err != nil {
		t.Fatalf("Logout() = %v, want nil despite revocation failure", err)
	}
	if len(cookies) == 0 {
		t.Errorf("Logout() returned no clearing cookies")
	}
}
