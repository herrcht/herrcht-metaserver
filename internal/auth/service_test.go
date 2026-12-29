package auth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

const testCookieSecret = "unit-test-cookie-secret-value-32bytes!"

// baseTestTime anchors every timestamp the tests seal into cookies so the
// fixed service clock and the payloads stay in sync regardless of when the
// suite runs.
var baseTestTime = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

// fakeProvider is a controllable provider implementation for service tests.
// Providers only prove identity during the callback: no refresh, revocation,
// or session validation exists anymore.
type fakeProvider struct {
	name string

	exchangeFn    func(code, verifier, nonce string) (*Profile, error)
	exchangeCalls int
	lastNonce     string
}

func (f *fakeProvider) Name() string { return f.name }

func (f *fakeProvider) AuthCodeURL(state, nonce, codeChallenge string) (string, error) {
	f.lastNonce = nonce
	return "https://provider.example/authorize?state=" + state +
		"&nonce=" + nonce + "&challenge=" + codeChallenge, nil
}

func (f *fakeProvider) ExchangeCode(_ context.Context, code, verifier, nonce string) (*Profile, error) {
	f.exchangeCalls++
	f.lastNonce = nonce
	if f.exchangeFn != nil {
		return f.exchangeFn(code, verifier, nonce)
	}
	return &Profile{ProviderUserID: "pid", DisplayName: "User", Verified: true}, nil
}

// memoryAccounts is an in-memory AccountStore for service tests. It
// enforces the same uniqueness rules as the SQL schema.
type memoryAccounts struct {
	users      map[string]*domain.User
	identities []domain.UserIdentity

	createErr error
}

func newMemoryAccounts() *memoryAccounts {
	return &memoryAccounts{users: make(map[string]*domain.User)}
}

func (m *memoryAccounts) CreateUserWithIdentity(_ context.Context, provider, providerUserID, displayName, avatarConfig string) (*domain.User, bool, error) {
	if m.createErr != nil {
		return nil, false, m.createErr
	}
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, false, err
	}
	if providerUserID == "" {
		return nil, false, errors.New("memory: empty provider user ID")
	}
	for _, identity := range m.identities {
		if identity.Provider == provider && identity.ProviderUserID == providerUserID {
			return m.users[identity.UserID], false, nil
		}
	}
	user := &domain.User{
		ID:                domain.NewUserID(),
		DisplayName:       displayName,
		AvatarConfig:      avatarConfig,
		ThemePreference:   domain.ThemeSystem,
		PreferredLanguage: domain.DefaultLanguage,
		CreatedAt:         baseTestTime,
		UpdatedAt:         baseTestTime,
	}
	m.users[user.ID] = user
	m.identities = append(m.identities, domain.UserIdentity{
		ID:             int64(len(m.identities) + 1),
		UserID:         user.ID,
		Provider:       provider,
		ProviderUserID: providerUserID,
		CreatedAt:      baseTestTime,
	})
	return user, true, nil
}

func (m *memoryAccounts) GetUserByID(_ context.Context, id string) (*domain.User, error) {
	user, ok := m.users[id]
	if !ok {
		return nil, domain.ErrUserNotFound
	}
	return user, nil
}

func (m *memoryAccounts) UpdateUserProfile(_ context.Context, id string, profile domain.UserProfile) (*domain.User, error) {
	user, ok := m.users[id]
	if !ok {
		return nil, domain.ErrUserNotFound
	}
	user.DisplayName = profile.DisplayName
	user.AvatarConfig = profile.AvatarConfig
	user.ThemePreference = profile.ThemePreference
	user.PreferredLanguage = profile.PreferredLanguage
	user.UpdatedAt = baseTestTime.Add(time.Hour)
	return user, nil
}

func (m *memoryAccounts) DeleteUser(_ context.Context, id string) error {
	if _, ok := m.users[id]; !ok {
		return domain.ErrUserNotFound
	}
	delete(m.users, id)
	kept := m.identities[:0]
	for _, identity := range m.identities {
		if identity.UserID != id {
			kept = append(kept, identity)
		}
	}
	m.identities = kept
	return nil
}

func (m *memoryAccounts) FindIdentity(_ context.Context, provider, providerUserID string) (*domain.UserIdentity, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, err
	}
	for i := range m.identities {
		if m.identities[i].Provider == provider && m.identities[i].ProviderUserID == providerUserID {
			return &m.identities[i], nil
		}
	}
	return nil, domain.ErrIdentityNotFound
}

func (m *memoryAccounts) FindUserIdentity(_ context.Context, userID string, provider string) (*domain.UserIdentity, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, err
	}
	for i := range m.identities {
		if m.identities[i].UserID == userID && m.identities[i].Provider == provider {
			return &m.identities[i], nil
		}
	}
	return nil, domain.ErrIdentityNotFound
}

func (m *memoryAccounts) ListIdentities(_ context.Context, userID string) ([]domain.UserIdentity, error) {
	out := make([]domain.UserIdentity, 0, 2)
	for _, identity := range m.identities {
		if identity.UserID == userID {
			out = append(out, identity)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Provider < out[j].Provider })
	return out, nil
}

func (m *memoryAccounts) AddIdentity(_ context.Context, userID string, provider, providerUserID string) error {
	if err := domain.ValidateProvider(provider); err != nil {
		return err
	}
	if providerUserID == "" {
		return errors.New("memory: empty provider user ID")
	}
	if _, err := m.FindIdentity(context.Background(), provider, providerUserID); err == nil {
		return domain.ErrConflict
	}
	if _, err := m.FindUserIdentity(context.Background(), userID, provider); err == nil {
		return domain.ErrConflict
	}
	m.identities = append(m.identities, domain.UserIdentity{
		ID:             int64(len(m.identities) + 1),
		UserID:         userID,
		Provider:       provider,
		ProviderUserID: providerUserID,
		CreatedAt:      baseTestTime,
	})
	return nil
}

func (m *memoryAccounts) RemoveIdentity(_ context.Context, userID string, provider string) error {
	for i, identity := range m.identities {
		if identity.UserID == userID && identity.Provider == provider {
			m.identities = append(m.identities[:i], m.identities[i+1:]...)
			return nil
		}
	}
	return domain.ErrIdentityNotFound
}

// stubPermissions is a no-op PermissionStore for service tests that do
// not exercise RBAC. RBAC behavior (role CRUD, anti-lockout, permission
// resolution) is covered end-to-end in the http package tests against the
// real storage repository.
type stubPermissions struct{}

func (stubPermissions) ListPermissions(context.Context) ([]domain.Permission, error) {
	return nil, nil
}
func (stubPermissions) ListRolesDetailed(context.Context) ([]domain.RoleDetail, error) {
	return nil, nil
}
func (stubPermissions) GetRole(context.Context, int64) (*domain.Role, error) {
	return nil, domain.ErrRoleNotFound
}
func (stubPermissions) ListRolePermissions(context.Context, int64) ([]string, error) {
	return nil, nil
}
func (stubPermissions) CreateRole(context.Context, string, string, string, int, []string) (*domain.Role, error) {
	return nil, domain.ErrRoleNotFound
}
func (stubPermissions) UpdateRole(context.Context, int64, string, string, int, []string) (*domain.Role, error) {
	return nil, domain.ErrRoleNotFound
}
func (stubPermissions) DeleteRole(context.Context, int64) error { return nil }
func (stubPermissions) CountRoleUsers(context.Context, int64) (int, error) {
	return 0, nil
}
func (stubPermissions) CountUsersWithRole(context.Context, string) (int, error) {
	return 0, nil
}
func (stubPermissions) ListUserRoles(context.Context, string) ([]domain.UserRole, error) {
	return nil, nil
}
func (stubPermissions) SetUserRoles(context.Context, string, []int64, string) error {
	return nil
}
func (stubPermissions) EffectivePermissions(context.Context, string) ([]string, error) {
	return nil, nil
}
func (stubPermissions) HasPermission(context.Context, string, string) (bool, error) {
	return false, nil
}
func (stubPermissions) SearchUsers(context.Context, string, int, int) ([]domain.User, int, error) {
	return nil, 0, nil
}

// memoryTokens is an in-memory RefreshTokenStore for service tests.
type memoryTokens struct {
	rows map[string]*memoryTokenRow
}

type memoryTokenRow struct {
	userID    string
	expiresAt time.Time
	revoked   bool
}

func newMemoryTokens() *memoryTokens {
	return &memoryTokens{rows: make(map[string]*memoryTokenRow)}
}

func (m *memoryTokens) CreateRefreshToken(_ context.Context, userID string, tokenHash string, expiresAt time.Time) error {
	m.rows[tokenHash] = &memoryTokenRow{userID: userID, expiresAt: expiresAt}
	return nil
}

func (m *memoryTokens) ConsumeRefreshToken(_ context.Context, tokenHash string, now time.Time) (string, error) {
	row, ok := m.rows[tokenHash]
	if !ok || row.revoked || !row.expiresAt.After(now) {
		return "", domain.ErrTokenInvalid
	}
	row.revoked = true
	return row.userID, nil
}

func (m *memoryTokens) RevokeRefreshToken(_ context.Context, tokenHash string) error {
	if row, ok := m.rows[tokenHash]; ok {
		row.revoked = true
	}
	return nil
}

// activeRows returns the non-revoked token hashes (test helper).
func (m *memoryTokens) activeRows() []string {
	out := make([]string, 0, len(m.rows))
	for hash, row := range m.rows {
		if !row.revoked {
			out = append(out, hash)
		}
	}
	sort.Strings(out)
	return out
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testEnv bundles a service with its in-memory stores and fixed clock.
type testEnv struct {
	svc      *Service
	accounts *memoryAccounts
	tokens   *memoryTokens
	clock    *testClock
}

func newTestEnv(t *testing.T, providers map[string]provider) *testEnv {
	t.Helper()
	clock := newTestClock(baseTestTime)
	accounts := newMemoryAccounts()
	tokens := newMemoryTokens()
	svc, err := newServiceWithProviders(providers, accounts, tokens, stubPermissions{}, testCookieSecret, clock.Now, discardLogger())
	if err != nil {
		t.Fatalf("newServiceWithProviders() returned error: %v", err)
	}
	return &testEnv{svc: svc, accounts: accounts, tokens: tokens, clock: clock}
}

func googleEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnv(t, map[string]provider{
		ProviderGoogle:  &fakeProvider{name: ProviderGoogle},
		ProviderDiscord: &fakeProvider{name: ProviderDiscord},
	})
}

// beginLogin performs BeginLogin and returns the transaction cookie.
func (e *testEnv) beginLogin(t *testing.T, providerName, returnTo string) *http.Cookie {
	t.Helper()
	_, cookie, err := e.svc.BeginLogin(context.Background(), providerName, returnTo)
	if err != nil {
		t.Fatalf("BeginLogin(%q) returned error: %v", providerName, err)
	}
	return cookie
}

// beginLink performs BeginLink and returns the transaction cookie.
func (e *testEnv) beginLink(t *testing.T, userID string, providerName string) *http.Cookie {
	t.Helper()
	_, cookie, err := e.svc.BeginLink(context.Background(), userID, providerName)
	if err != nil {
		t.Fatalf("BeginLink(%q, %q) returned error: %v", userID, providerName, err)
	}
	return cookie
}

// openTx decrypts a transaction cookie for assertions.
func (e *testEnv) openTx(t *testing.T, cookie *http.Cookie) LoginTx {
	t.Helper()
	var tx LoginTx
	if err := e.svc.sealer.Open(cookie.Value, &tx); err != nil {
		t.Fatalf("open tx cookie: %v", err)
	}
	return tx
}

// callbackQuery builds a provider callback query for the given transaction.
func (e *testEnv) callbackQuery(t *testing.T, txCookie *http.Cookie) url.Values {
	t.Helper()
	tx := e.openTx(t, txCookie)
	return url.Values{"code": {"code-abc"}, "state": {tx.State}}
}

// completeCallback runs CompleteCallback against the fake provider.
func (e *testEnv) completeCallback(t *testing.T, providerName string, txCookie *http.Cookie, query url.Values) (CallbackResult, error) {
	t.Helper()
	return e.svc.CompleteCallback(context.Background(), providerName, query, txCookie)
}

func findResultCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestBeginLoginCreatesEncryptedLoginTx(t *testing.T) {
	env := googleEnv(t)

	authURL, cookie, err := env.svc.BeginLogin(context.Background(), ProviderGoogle, "/servers?page=2")
	if err != nil {
		t.Fatalf("BeginLogin() returned error: %v", err)
	}
	if authURL == "" || !strings.HasPrefix(authURL, "https://provider.example/authorize") {
		t.Errorf("authURL = %q, want the provider authorize URL", authURL)
	}
	if cookie.Name != TxCookieName || !cookie.HttpOnly {
		t.Errorf("tx cookie = %+v, want an HttpOnly %s cookie", cookie, TxCookieName)
	}
	tx := env.openTx(t, cookie)
	if tx.Intent != IntentLogin {
		t.Errorf("tx.Intent = %q, want %q", tx.Intent, IntentLogin)
	}
	if tx.Provider != ProviderGoogle || tx.ReturnTo != "/servers?page=2" {
		t.Errorf("tx = %+v", tx)
	}
	if tx.State == "" || tx.Verifier == "" || tx.Nonce == "" {
		t.Errorf("tx is missing state/verifier/nonce: %+v", tx)
	}
}

func TestBeginLoginRejectsInvalidInput(t *testing.T) {
	env := googleEnv(t)

	if _, _, err := env.svc.BeginLogin(context.Background(), "github", "/"); !errors.Is(err, ErrUnknownProvider) {
		t.Errorf("BeginLogin(github) = %v, want ErrUnknownProvider", err)
	}
	if _, _, err := env.svc.BeginLogin(context.Background(), ProviderGoogle, "https://evil.example.com"); err == nil {
		t.Errorf("BeginLogin(open redirect) = nil, want validation error")
	}
}

func TestBeginLinkCarriesIntentAndUser(t *testing.T) {
	env := googleEnv(t)

	const linkUUID = "44444444-4444-4444-8444-444444444444"
	_, cookie, err := env.svc.BeginLink(context.Background(), linkUUID, ProviderDiscord)
	if err != nil {
		t.Fatalf("BeginLink() returned error: %v", err)
	}
	tx := env.openTx(t, cookie)
	if tx.Intent != IntentLink || tx.UserID != linkUUID {
		t.Errorf("tx = %+v, want intent=link user_id=%s", tx, linkUUID)
	}
	if tx.ReturnTo != "/account" {
		t.Errorf("tx.ReturnTo = %q, want /account", tx.ReturnTo)
	}
	if _, _, err := env.svc.BeginLink(context.Background(), "0", ProviderDiscord); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("BeginLink(legacy numeric ID) = %v, want ErrUserNotFound", err)
	}
}

func TestCompleteCallbackRegistersNewUser(t *testing.T) {
	env := googleEnv(t)
	tx := env.beginLogin(t, ProviderGoogle, "/")

	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	// New users land on the onboarding page.
	if result.Redirect != "/account?welcome=1" {
		t.Errorf("Redirect = %q, want /account?welcome=1", result.Redirect)
	}
	if result.AccessCookie == nil || result.RefreshCookie == nil || result.CSRFCookie == nil {
		t.Fatalf("callback did not issue all credential cookies: %+v", result)
	}
	if !result.AccessCookie.HttpOnly || !result.RefreshCookie.HttpOnly {
		t.Errorf("credential cookies must be HttpOnly")
	}
	if result.CSRFCookie.HttpOnly {
		t.Errorf("CSRF cookie must stay readable by the web UI")
	}
	// The transaction cookie is consumed.
	cleared := findResultCookie(t, result.ClearCookies, TxCookieName)
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("transaction cookie was not cleared: %+v", cleared)
	}
	// Exactly one account and one identity exist.
	if len(env.accounts.users) != 1 || len(env.accounts.identities) != 1 {
		t.Fatalf("accounts = %d, identities = %d, want 1 and 1", len(env.accounts.users), len(env.accounts.identities))
	}
	var user *domain.User
	for _, u := range env.accounts.users {
		user = u
	}
	if user.DisplayName != "User" {
		t.Errorf("DisplayName = %q, want the provider profile name", user.DisplayName)
	}
	// The assigned avatar must be a valid catalog configuration with every
	// category populated.
	cfg, err := avatar.ParseJSON([]byte(user.AvatarConfig))
	if err != nil {
		t.Fatalf("stored avatar_config is invalid: %v (%q)", err, user.AvatarConfig)
	}
	if cfg.Background == "" || cfg.Head == "" || cfg.Eyes == "" ||
		cfg.Mouth == "" || cfg.Headgear == "" || cfg.Accent == "" {
		t.Errorf("random avatar config has empty parts: %+v", cfg)
	}
	// A refresh token row exists for the account (hashed, never plaintext).
	if len(env.tokens.rows) != 1 {
		t.Fatalf("refresh token rows = %d, want 1", len(env.tokens.rows))
	}
	for hash := range env.tokens.rows {
		if hash == result.RefreshCookie.Value {
			t.Errorf("refresh token stored in plaintext")
		}
		if len(hash) != 64 {
			t.Errorf("token hash = %q, want a SHA-256 hex digest", hash)
		}
	}
}

func TestCompleteCallbackNewUserKeepsExplicitReturnTo(t *testing.T) {
	env := googleEnv(t)
	tx := env.beginLogin(t, ProviderGoogle, "/servers")

	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	if result.Redirect != "/servers" {
		t.Errorf("Redirect = %q, want the explicit return path", result.Redirect)
	}
}

func TestCompleteCallbackExistingIdentitySignsIn(t *testing.T) {
	env := googleEnv(t)

	// First login registers the account.
	tx1 := env.beginLogin(t, ProviderGoogle, "/")
	first, err := env.completeCallback(t, ProviderGoogle, tx1, env.callbackQuery(t, tx1))
	if err != nil {
		t.Fatalf("first CompleteCallback() returned error: %v", err)
	}
	firstUserID, err := env.svc.signer.Verify(first.AccessCookie.Value, baseTestTime)
	if err != nil {
		t.Fatalf("verify first access token: %v", err)
	}

	// A second login with the same provider identity reuses the account.
	tx2 := env.beginLogin(t, ProviderGoogle, "/home")
	second, err := env.completeCallback(t, ProviderGoogle, tx2, env.callbackQuery(t, tx2))
	if err != nil {
		t.Fatalf("second CompleteCallback() returned error: %v", err)
	}
	if second.Redirect != "/home" {
		t.Errorf("Redirect = %q, want /home", second.Redirect)
	}
	secondUserID, err := env.svc.signer.Verify(second.AccessCookie.Value, baseTestTime)
	if err != nil {
		t.Fatalf("verify second access token: %v", err)
	}
	if secondUserID != firstUserID {
		t.Errorf("second login created a new account (%s != %s)", secondUserID, firstUserID)
	}
	if len(env.accounts.users) != 1 {
		t.Errorf("users = %d, want 1", len(env.accounts.users))
	}
	// The previous refresh token stays valid until used: two rows exist,
	// none revoked (the old one is only revoked on rotation or logout).
	if len(env.tokens.rows) != 2 {
		t.Errorf("refresh token rows = %d, want 2", len(env.tokens.rows))
	}
}

func TestCompleteCallbackUnverifiedAccount(t *testing.T) {
	env := googleEnv(t)
	env.svc.providers[ProviderGoogle] = &fakeProvider{
		name: ProviderGoogle,
		exchangeFn: func(code, verifier, nonce string) (*Profile, error) {
			return nil, ErrUnverified
		},
	}

	tx := env.beginLogin(t, ProviderGoogle, "/")
	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	if result.Redirect != "/login?error=unverified_account" {
		t.Errorf("Redirect = %q, want /login?error=unverified_account", result.Redirect)
	}
	if result.AccessCookie != nil || result.RefreshCookie != nil {
		t.Errorf("unverified account received credential cookies")
	}
	if len(env.accounts.users) != 0 {
		t.Errorf("unverified account created %d users, want 0", len(env.accounts.users))
	}
}

func TestCompleteCallbackInvalidState(t *testing.T) {
	env := googleEnv(t)

	// Missing transaction cookie.
	if _, err := env.completeCallback(t, ProviderGoogle, nil, url.Values{"code": {"c"}, "state": {"s"}}); !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteCallback(no tx) = %v, want ErrInvalidState", err)
	}
	// Forged state.
	tx := env.beginLogin(t, ProviderGoogle, "/")
	query := url.Values{"code": {"c"}, "state": {"forged"}}
	if _, err := env.completeCallback(t, ProviderGoogle, tx, query); !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteCallback(forged state) = %v, want ErrInvalidState", err)
	}
	// Tampered transaction cookie.
	tampered := &http.Cookie{Name: TxCookieName, Value: "tampered-value"}
	if _, err := env.completeCallback(t, ProviderGoogle, tampered, query); !errors.Is(err, ErrInvalidState) {
		t.Errorf("CompleteCallback(tampered tx) = %v, want ErrInvalidState", err)
	}
}

func TestCompleteCallbackProviderDenial(t *testing.T) {
	env := googleEnv(t)

	// Login intent: back to the login page.
	tx := env.beginLogin(t, ProviderGoogle, "/")
	query := url.Values{"error": {"access_denied"}}
	result, err := env.completeCallback(t, ProviderGoogle, tx, query)
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	if result.Redirect != "/login?error=access_denied" {
		t.Errorf("login denial Redirect = %q", result.Redirect)
	}

	// Link intent: back to the account page.
	tx = env.beginLink(t, "55555555-5555-4555-8555-555555555555", ProviderGoogle)
	result, err = env.completeCallback(t, ProviderGoogle, tx, query)
	if err != nil {
		t.Fatalf("CompleteCallback(link) returned error: %v", err)
	}
	if result.Redirect != "/account?error=access_denied" {
		t.Errorf("link denial Redirect = %q, want /account?error=access_denied", result.Redirect)
	}
}

// linkUser registers a user through the full login flow and returns its ID.
func (e *testEnv) linkUser(t *testing.T, providerName, providerUserID, displayName string) string {
	t.Helper()
	e.svc.providers[providerName] = &fakeProvider{
		name: providerName,
		exchangeFn: func(code, verifier, nonce string) (*Profile, error) {
			return &Profile{ProviderUserID: providerUserID, DisplayName: displayName, Verified: true}, nil
		},
	}
	tx := e.beginLogin(t, providerName, "/")
	result, err := e.completeCallback(t, providerName, tx, e.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("registration CompleteCallback() returned error: %v", err)
	}
	userID, err := e.svc.signer.Verify(result.AccessCookie.Value, baseTestTime)
	if err != nil {
		t.Fatalf("verify access token: %v", err)
	}
	return userID
}

func TestCompleteCallbackLinkSuccess(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "google-sub-1", "Ada")

	// The user starts a Discord link flow; the provider proves a new,
	// unlinked Discord identity.
	env.svc.providers[ProviderDiscord] = &fakeProvider{
		name: ProviderDiscord,
		exchangeFn: func(code, verifier, nonce string) (*Profile, error) {
			return &Profile{ProviderUserID: "discord-sub-9", DisplayName: "Ada D", Verified: true}, nil
		},
	}
	tx := env.beginLink(t, userID, ProviderDiscord)
	result, err := env.completeCallback(t, ProviderDiscord, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback(link) returned error: %v", err)
	}
	if result.Redirect != "/account?linked=discord" {
		t.Errorf("Redirect = %q, want /account?linked=discord", result.Redirect)
	}
	// No new account was created; the identity was attached.
	if len(env.accounts.users) != 1 {
		t.Errorf("users = %d, want 1 (linking must not register)", len(env.accounts.users))
	}
	identities, _ := env.accounts.ListIdentities(context.Background(), userID)
	if len(identities) != 2 {
		t.Errorf("identities = %d, want 2 after linking", len(identities))
	}
	// A link callback never issues session cookies.
	if result.AccessCookie != nil || result.RefreshCookie != nil {
		t.Errorf("link callback issued credential cookies")
	}
}

func TestCompleteCallbackLinkIdentityAlreadyLinked(t *testing.T) {
	env := googleEnv(t)
	// User A owns the Discord identity.
	userA := env.linkUser(t, ProviderDiscord, "shared-discord", "User A")
	// User B exists with a different identity.
	userB := env.linkUser(t, ProviderGoogle, "b-google", "User B")

	// B tries to link the same external Discord identity.
	env.svc.providers[ProviderDiscord] = &fakeProvider{
		name: ProviderDiscord,
		exchangeFn: func(code, verifier, nonce string) (*Profile, error) {
			return &Profile{ProviderUserID: "shared-discord", DisplayName: "User A", Verified: true}, nil
		},
	}
	tx := env.beginLink(t, userB, ProviderDiscord)
	result, err := env.completeCallback(t, ProviderDiscord, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback(link) returned error: %v", err)
	}
	if result.Redirect != "/account?error=identity_already_linked" {
		t.Errorf("Redirect = %q, want /account?error=identity_already_linked", result.Redirect)
	}
	// Nothing changed: B still has exactly one identity.
	identities, _ := env.accounts.ListIdentities(context.Background(), userB)
	if len(identities) != 1 {
		t.Errorf("user B identities = %d, want 1 (rejection must not modify anything)", len(identities))
	}
	_ = userA
}

func TestCompleteCallbackLinkProviderAlreadyLinked(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	// The user already links Discord with another account.
	if err := env.accounts.AddIdentity(context.Background(), userID, ProviderDiscord, "existing-discord"); err != nil {
		t.Fatalf("AddIdentity() returned error: %v", err)
	}

	// Linking a *different* Discord identity must still be rejected: one
	// link per provider per account.
	env.svc.providers[ProviderDiscord] = &fakeProvider{
		name: ProviderDiscord,
		exchangeFn: func(code, verifier, nonce string) (*Profile, error) {
			return &Profile{ProviderUserID: "other-discord", DisplayName: "Other", Verified: true}, nil
		},
	}
	tx := env.beginLink(t, userID, ProviderDiscord)
	result, err := env.completeCallback(t, ProviderDiscord, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback(link) returned error: %v", err)
	}
	if result.Redirect != "/account?error=provider_already_linked" {
		t.Errorf("Redirect = %q, want /account?error=provider_already_linked", result.Redirect)
	}
}

func TestCompleteCallbackLinkUnverified(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	env.svc.providers[ProviderDiscord] = &fakeProvider{
		name: ProviderDiscord,
		exchangeFn: func(code, verifier, nonce string) (*Profile, error) {
			return nil, ErrUnverified
		},
	}
	tx := env.beginLink(t, userID, ProviderDiscord)
	result, err := env.completeCallback(t, ProviderDiscord, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback(link) returned error: %v", err)
	}
	if result.Redirect != "/account?error=unverified_account" {
		t.Errorf("Redirect = %q, want /account?error=unverified_account", result.Redirect)
	}
}

func TestCompleteCallbackLinkUserDeleted(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	tx := env.beginLink(t, userID, ProviderDiscord)
	// The account is deleted while the provider round-trip is in flight.
	if err := env.accounts.DeleteUser(context.Background(), userID); err != nil {
		t.Fatalf("DeleteUser() returned error: %v", err)
	}
	result, err := env.completeCallback(t, ProviderDiscord, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback(link) returned error: %v", err)
	}
	if result.Redirect != "/login?error=session_expired" {
		t.Errorf("Redirect = %q, want /login?error=session_expired", result.Redirect)
	}
}

// --- Authenticate / rotation ---

// authenticateWith performs Authenticate on a request carrying the given
// cookies.
func (e *testEnv) authenticateWith(t *testing.T, cookies ...*http.Cookie) (*Session, []*http.Cookie, error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return e.svc.Authenticate(context.Background(), r)
}

func TestAuthenticateValidAccessToken(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	tx := env.beginLogin(t, ProviderGoogle, "/")
	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}

	session, rotated, err := env.authenticateWith(t, result.AccessCookie)
	if err != nil {
		t.Fatalf("Authenticate() returned error: %v", err)
	}
	if session == nil || session.UserID != userID {
		t.Errorf("session = %+v, want user %s", session, userID)
	}
	if len(rotated) != 0 {
		t.Errorf("a valid access token must not rotate cookies, got %d", len(rotated))
	}
}

func TestAuthenticateRotatesExpiredAccessToken(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	tx := env.beginLogin(t, ProviderGoogle, "/")
	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	oldRefreshValue := result.RefreshCookie.Value
	oldRefreshHash := HashRefreshToken(oldRefreshValue)

	// Mint an access JWT that expired 30 minutes before the current clock.
	expiredAccess, err := env.svc.signer.Sign(userID, baseTestTime.Add(-time.Hour), 15*time.Minute)
	if err != nil {
		t.Fatalf("sign expired token: %v", err)
	}
	refreshCookie := &http.Cookie{Name: RefreshTokenCookieName, Value: oldRefreshValue}

	session, rotated, err := env.authenticateWith(t,
		&http.Cookie{Name: AccessTokenCookieName, Value: expiredAccess}, refreshCookie)
	if err != nil {
		t.Fatalf("Authenticate() returned error: %v", err)
	}
	if session == nil || session.UserID != userID {
		t.Fatalf("session = %+v, want user %s", session, userID)
	}
	// Both cookies are rotated for this very request.
	if len(rotated) != 2 {
		t.Fatalf("rotated cookies = %d, want 2 (access + refresh)", len(rotated))
	}
	newAccess := findResultCookie(t, rotated, AccessTokenCookieName)
	newRefresh := findResultCookie(t, rotated, RefreshTokenCookieName)
	if newAccess == nil || newRefresh == nil {
		t.Fatalf("rotation did not set both cookies: %+v", rotated)
	}
	if newRefresh.Value == oldRefreshValue {
		t.Errorf("refresh token was not rotated")
	}
	// The old refresh row is revoked and the new one is active. (The
	// registration helper logged in once before, so its own token row is
	// still active as well.)
	if row, ok := env.tokens.rows[oldRefreshHash]; !ok || !row.revoked {
		t.Errorf("old refresh token row was not revoked")
	}
	newHash := HashRefreshToken(newRefresh.Value)
	if row, ok := env.tokens.rows[newHash]; !ok || row.revoked {
		t.Errorf("new refresh token row is missing or revoked")
	}
	for _, hash := range env.tokens.activeRows() {
		if hash == oldRefreshHash {
			t.Errorf("rotated-out refresh token is still active")
		}
	}
	// Replaying the old refresh token fails.
	if _, _, err := env.authenticateWith(t, refreshCookie); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("replayed refresh token = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthenticateTamperedAccessFallsBackToRefresh(t *testing.T) {
	env := googleEnv(t)
	env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	tx := env.beginLogin(t, ProviderGoogle, "/")
	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}

	tampered := &http.Cookie{Name: AccessTokenCookieName, Value: result.AccessCookie.Value + "x"}
	refreshCookie := result.RefreshCookie
	session, rotated, err := env.authenticateWith(t, tampered, refreshCookie)
	if err != nil {
		t.Fatalf("Authenticate() with tampered access = %v, want rotation via refresh", err)
	}
	if session == nil || len(rotated) != 2 {
		t.Errorf("session = %+v, rotated = %d, want rotation", session, len(rotated))
	}
}

func TestAuthenticateRevokedRefreshToken(t *testing.T) {
	env := googleEnv(t)
	env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	tx := env.beginLogin(t, ProviderGoogle, "/")
	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	// Simulate a logout that revoked the token server-side.
	if err := env.tokens.RevokeRefreshToken(context.Background(), HashRefreshToken(result.RefreshCookie.Value)); err != nil {
		t.Fatalf("RevokeRefreshToken() returned error: %v", err)
	}

	if _, _, err := env.authenticateWith(t, result.RefreshCookie); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate(revoked refresh) = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthenticateMissingCredentials(t *testing.T) {
	env := googleEnv(t)

	if _, _, err := env.authenticateWith(t); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate(no cookies) = %v, want ErrUnauthenticated", err)
	}
	// A garbage access token without a refresh token also fails cleanly.
	if _, _, err := env.authenticateWith(t, &http.Cookie{Name: AccessTokenCookieName, Value: "garbage"}); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Authenticate(garbage access) = %v, want ErrUnauthenticated", err)
	}
}

func TestUserActive(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	if err := env.svc.UserActive(context.Background(), userID); err != nil {
		t.Errorf("UserActive(existing) = %v, want nil", err)
	}
	if err := env.accounts.DeleteUser(context.Background(), userID); err != nil {
		t.Fatalf("DeleteUser() returned error: %v", err)
	}
	if err := env.svc.UserActive(context.Background(), userID); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("UserActive(deleted) = %v, want ErrUnauthenticated", err)
	}
}

func TestLogoutRevokesRefreshToken(t *testing.T) {
	env := googleEnv(t)
	env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	tx := env.beginLogin(t, ProviderGoogle, "/")
	result, err := env.completeCallback(t, ProviderGoogle, tx, env.callbackQuery(t, tx))
	if err != nil {
		t.Fatalf("CompleteCallback() returned error: %v", err)
	}
	refreshHash := HashRefreshToken(result.RefreshCookie.Value)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	r.AddCookie(result.RefreshCookie)
	cookies, err := env.svc.Logout(context.Background(), r)
	if err != nil {
		t.Fatalf("Logout() returned error: %v", err)
	}
	if row, ok := env.tokens.rows[refreshHash]; !ok || !row.revoked {
		t.Errorf("logout did not revoke the refresh token row")
	}
	// All auth state is cleared: access, refresh, and CSRF cookies.
	names := map[string]bool{}
	for _, cookie := range cookies {
		if cookie.MaxAge >= 0 {
			t.Errorf("clear cookie %q has a non-negative MaxAge", cookie.Name)
		}
		names[cookie.Name] = true
	}
	for _, name := range []string{AccessTokenCookieName, RefreshTokenCookieName, CSRFCookieName} {
		if !names[name] {
			t.Errorf("logout did not clear the %q cookie", name)
		}
	}
}

func TestLogoutWithoutRefreshTokenIsIdempotent(t *testing.T) {
	env := googleEnv(t)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	if _, err := env.svc.Logout(context.Background(), r); err != nil {
		t.Errorf("Logout(no cookies) = %v, want nil", err)
	}
}

// --- Account management ---

func TestProfileAndAvatarConfig(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	profile, err := env.svc.Profile(context.Background(), userID)
	if err != nil {
		t.Fatalf("Profile() returned error: %v", err)
	}
	if profile.UserID != userID || profile.DisplayName != "Ada" {
		t.Errorf("profile = %+v, want user %s named Ada", profile, userID)
	}
	if len(profile.LinkedProviders) != 1 || profile.LinkedProviders[0] != ProviderGoogle {
		t.Errorf("LinkedProviders = %v, want [google]", profile.LinkedProviders)
	}
	if err := avatar.Validate(profile.AvatarConfig); err != nil {
		t.Errorf("profile avatar config is invalid: %v", err)
	}
	if _, err := env.svc.Profile(context.Background(), domain.NewUserID()); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("Profile(unknown) = %v, want ErrUserNotFound", err)
	}
}

func TestUpdateAccountValidation(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")
	base := AccountUpdateForTest("Ada", avatar.Default())

	// Invalid display names are rejected.
	bad := base
	bad.DisplayName = ""
	if _, err := env.svc.UpdateAccount(context.Background(), userID, bad); err == nil {
		t.Errorf("UpdateAccount(empty name) = nil, want validation error")
	}
	bad.DisplayName = "<script>alert(1)</script>"
	if _, err := env.svc.UpdateAccount(context.Background(), userID, bad); err == nil {
		t.Errorf("UpdateAccount(injectable name) = nil, want validation error")
	}
	// Invalid avatar configurations are rejected.
	bad = base
	bad.AvatarConfig.Background = "not-a-part"
	if _, err := env.svc.UpdateAccount(context.Background(), userID, bad); !errors.Is(err, avatar.ErrInvalidConfig) {
		t.Errorf("UpdateAccount(bad avatar) = %v, want avatar.ErrInvalidConfig", err)
	}
	// Invalid theme preferences are rejected.
	bad = base
	bad.ThemePreference = "sepia"
	if _, err := env.svc.UpdateAccount(context.Background(), userID, bad); !errors.Is(err, domain.ErrInvalidTheme) {
		t.Errorf("UpdateAccount(bad theme) = %v, want domain.ErrInvalidTheme", err)
	}
	// Unregistered languages are rejected.
	bad = base
	bad.Language = "fr"
	if _, err := env.svc.UpdateAccount(context.Background(), userID, bad); !errors.Is(err, domain.ErrInvalidLanguage) {
		t.Errorf("UpdateAccount(bad language) = %v, want domain.ErrInvalidLanguage", err)
	}
	// A valid update persists, including preferences.
	good := AccountUpdateForTest("Ada Lovelace", avatar.Default())
	good.ThemePreference = domain.ThemeDark
	good.Language = "pt"
	profile, err := env.svc.UpdateAccount(context.Background(), userID, good)
	if err != nil {
		t.Fatalf("UpdateAccount() returned error: %v", err)
	}
	if profile.DisplayName != "Ada Lovelace" {
		t.Errorf("DisplayName = %q, want the updated name", profile.DisplayName)
	}
	if profile.ThemePreference != domain.ThemeDark || profile.Language != "pt" {
		t.Errorf("preferences = (%q, %q), want (dark, pt)", profile.ThemePreference, profile.Language)
	}
}

// AccountUpdateForTest builds a valid AccountUpdate base for tests.
func AccountUpdateForTest(displayName string, cfg avatar.Config) AccountUpdate {
	return AccountUpdate{
		DisplayName:     displayName,
		AvatarConfig:    cfg,
		ThemePreference: domain.ThemeSystem,
		Language:        domain.DefaultLanguage,
	}
}

func TestLinkProviderSentinels(t *testing.T) {
	env := googleEnv(t)
	userA := env.linkUser(t, ProviderGoogle, "g-a", "A")
	userB := env.linkUser(t, ProviderDiscord, "d-b", "B")

	// The external identity is already linked to another account.
	if err := env.svc.LinkProvider(context.Background(), userB, ProviderGoogle, "g-a"); !errors.Is(err, ErrIdentityAlreadyLinked) {
		t.Errorf("LinkProvider(existing identity) = %v, want ErrIdentityAlreadyLinked", err)
	}
	// The account already links the provider.
	if err := env.svc.LinkProvider(context.Background(), userA, ProviderGoogle, "g-other"); !errors.Is(err, ErrProviderAlreadyLinked) {
		t.Errorf("LinkProvider(second google link) = %v, want ErrProviderAlreadyLinked", err)
	}
	// A fresh provider links successfully.
	if err := env.svc.LinkProvider(context.Background(), userA, ProviderDiscord, "d-a"); err != nil {
		t.Errorf("LinkProvider(fresh) = %v, want nil", err)
	}
}

func TestUnlinkProviderRules(t *testing.T) {
	env := googleEnv(t)
	userID := env.linkUser(t, ProviderGoogle, "g-sub", "Ada")

	// The last remaining identity cannot be removed.
	if err := env.svc.UnlinkProvider(context.Background(), userID, ProviderGoogle); !errors.Is(err, ErrLastIdentity) {
		t.Errorf("UnlinkProvider(last) = %v, want ErrLastIdentity", err)
	}
	// Unlinking an unlinked provider is a not-found.
	if err := env.accounts.AddIdentity(context.Background(), userID, ProviderDiscord, "d-sub"); err != nil {
		t.Fatalf("AddIdentity() returned error: %v", err)
	}
	if err := env.svc.UnlinkProvider(context.Background(), userID, ProviderDiscord); err != nil {
		t.Errorf("UnlinkProvider(secondary) = %v, want nil", err)
	}
	if err := env.svc.UnlinkProvider(context.Background(), userID, ProviderDiscord); !errors.Is(err, domain.ErrIdentityNotFound) {
		t.Errorf("UnlinkProvider(missing) = %v, want domain.ErrIdentityNotFound", err)
	}
	// Now Google is the last identity again.
	if err := env.svc.UnlinkProvider(context.Background(), userID, ProviderGoogle); !errors.Is(err, ErrLastIdentity) {
		t.Errorf("UnlinkProvider(last again) = %v, want ErrLastIdentity", err)
	}
}

func TestSafeDisplayName(t *testing.T) {
	if got := safeDisplayName(ProviderGoogle, "Ada Lovelace"); got != "Ada Lovelace" {
		t.Errorf("safeDisplayName(valid) = %q", got)
	}
	if got := safeDisplayName(ProviderGoogle, "Ada 😄"); got != "Google User" {
		t.Errorf("safeDisplayName(emoji) = %q, want the provider fallback", got)
	}
	if got := safeDisplayName(ProviderGoogle, strings.Repeat("x", 100)); got != "Google User" {
		t.Errorf("safeDisplayName(too long) = %q, want the provider fallback", got)
	}
	if got := safeDisplayName(ProviderDiscord, ""); got != "Discord User" {
		t.Errorf("safeDisplayName(empty) = %q, want the Discord fallback", got)
	}
}

func TestNewServiceRequiresStores(t *testing.T) {
	if _, err := NewService(Config{CookieSecret: testCookieSecret}, nil, newMemoryTokens(), stubPermissions{}, discardLogger()); err == nil {
		t.Errorf("NewService(nil accounts) = nil, want error")
	}
	if _, err := NewService(Config{CookieSecret: testCookieSecret}, newMemoryAccounts(), nil, stubPermissions{}, discardLogger()); err == nil {
		t.Errorf("NewService(nil tokens) = nil, want error")
	}
	if _, err := NewService(Config{CookieSecret: testCookieSecret}, newMemoryAccounts(), newMemoryTokens(), nil, discardLogger()); err == nil {
		t.Errorf("NewService(nil permissions) = nil, want error")
	}
	if _, err := NewService(Config{}, newMemoryAccounts(), newMemoryTokens(), stubPermissions{}, discardLogger()); err == nil {
		t.Errorf("NewService(empty secret) = nil, want error")
	}
}
