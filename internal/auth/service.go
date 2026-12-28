package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
	"github.com/herrcht/herrcht-metaserver/internal/i18n"
)

// AccountStore persists internal accounts and their external provider
// identities. Implementations must not store provider tokens, emails, or
// admin flags.
type AccountStore interface {
	CreateUserWithIdentity(ctx context.Context, provider, providerUserID, displayName, avatarConfig string) (*domain.User, bool, error)
	GetUserByID(ctx context.Context, id int64) (*domain.User, error)
	UpdateUserProfile(ctx context.Context, id int64, profile domain.UserProfile) (*domain.User, error)
	DeleteUser(ctx context.Context, id int64) error
	FindIdentity(ctx context.Context, provider, providerUserID string) (*domain.UserIdentity, error)
	FindUserIdentity(ctx context.Context, userID int64, provider string) (*domain.UserIdentity, error)
	ListIdentities(ctx context.Context, userID int64) ([]domain.UserIdentity, error)
	AddIdentity(ctx context.Context, userID int64, provider, providerUserID string) error
	RemoveIdentity(ctx context.Context, userID int64, provider string) error
}

// RefreshTokenStore persists the hashed, rotating refresh tokens. Only
// SHA-256 hashes are stored; plaintext tokens never touch the database.
type RefreshTokenStore interface {
	CreateRefreshToken(ctx context.Context, userID int64, tokenHash string, expiresAt time.Time) error
	ConsumeRefreshToken(ctx context.Context, tokenHash string, now time.Time) (int64, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error
}

// Permission codes of the service. The canonical catalog (with
// descriptions) lives in the 005_rbac migration seed; these constants are
// the compile-time handles used by routes and policy checks.
const (
	PermRoleView          = "ROLE_VIEW"
	PermRoleCreate        = "ROLE_CREATE"
	PermRoleUpdate        = "ROLE_UPDATE"
	PermRoleDelete        = "ROLE_DELETE"
	PermUserView          = "USER_VIEW"
	PermUserSearch        = "USER_SEARCH"
	PermUserAssignRole    = "USER_ASSIGN_ROLE"
	PermServerCreate      = "SERVER_CREATE"
	PermServerUpdateAny   = "SERVER_UPDATE_ANY"
	PermServerDeleteAny   = "SERVER_DELETE_ANY"
	PermServerSetOfficial = "SERVER_SET_OFFICIAL"
	PermCommentDeleteAny  = "COMMENT_DELETE_ANY"
)

// RoleAdminCode is the built-in administrator role. adminEssential
// Permissions are the permissions the ADMIN role must always retain: an
// administrator must never be able to strip the ability to manage roles
// or assign them (anti-lockout).
const RoleAdminCode = "ADMIN"

var adminEssentialPermissions = []string{PermRoleUpdate, PermUserAssignRole}

// PermissionStore resolves and manages the global RBAC graph: the
// permission catalog, roles, grants, and global user-role assignments.
// Effective permissions are always computed fresh from the database so
// revocations take effect immediately.
type PermissionStore interface {
	ListPermissions(ctx context.Context) ([]domain.Permission, error)
	ListRolesDetailed(ctx context.Context) ([]domain.RoleDetail, error)
	GetRole(ctx context.Context, id int64) (*domain.Role, error)
	ListRolePermissions(ctx context.Context, roleID int64) ([]string, error)
	CreateRole(ctx context.Context, code, name, description string, priority int, permissionCodes []string) (*domain.Role, error)
	UpdateRole(ctx context.Context, id int64, name, description string, priority int, permissionCodes []string) (*domain.Role, error)
	DeleteRole(ctx context.Context, id int64) error
	CountRoleUsers(ctx context.Context, roleID int64) (int, error)
	CountUsersWithRole(ctx context.Context, roleCode string) (int, error)
	ListUserRoles(ctx context.Context, userID int64) ([]domain.UserRole, error)
	SetUserRoles(ctx context.Context, userID int64, roleIDs []int64, assignedBy int64) error
	EffectivePermissions(ctx context.Context, userID int64) ([]string, error)
	HasPermission(ctx context.Context, userID int64, code string) (bool, error)
	SearchUsers(ctx context.Context, query string, page, size int) ([]domain.User, int, error)
}

// RoleInput is the writable shape of a role for create/update requests.
// The code is immutable on update.
type RoleInput struct {
	Code        string
	Name        string
	Description string
	Priority    int
	Permissions []string
}

// Transaction intents carried by the encrypted OAuth transaction cookie.
const (
	// IntentLogin signs in (or registers) an account from an external
	// identity.
	IntentLogin = "login"
	// IntentLink attaches an external identity to an already
	// authenticated account.
	IntentLink = "link"
)

// Defaults for the authentication service.
const defaultProviderTimeout = 15 * time.Second

// Sentinel errors of the account and linking flows.
var (
	// ErrIdentityAlreadyLinked indicates the external provider identity
	// is already linked to some account (the same or a different one).
	ErrIdentityAlreadyLinked = errors.New("auth: identity already linked")
	// ErrProviderAlreadyLinked indicates the account already links an
	// identity for the requested provider.
	ErrProviderAlreadyLinked = errors.New("auth: provider already linked")
	// ErrLastIdentity indicates the account's only remaining provider
	// identity cannot be unlinked (accounts must never be orphaned).
	ErrLastIdentity = errors.New("auth: cannot unlink the last identity")
	// ErrUserNotFound indicates the internal account no longer exists
	// (deleted between token issuance and request handling).
	ErrUserNotFound = errors.New("auth: user not found")
	// ErrRoleNotFound indicates no role matches the given ID.
	ErrRoleNotFound = errors.New("auth: role not found")
	// ErrRoleCodeExists indicates a role code is already taken.
	ErrRoleCodeExists = errors.New("auth: role code already exists")
	// ErrSystemRole indicates a built-in role protected from deletion.
	ErrSystemRole = errors.New("auth: system role is protected")
	// ErrRoleInUse indicates a role is still assigned to users.
	ErrRoleInUse = errors.New("auth: role is still assigned")
	// ErrUnknownPermission indicates a permission code outside the fixed
	// catalog.
	ErrUnknownPermission = errors.New("auth: unknown permission")
	// ErrLastAdmin indicates removing the ADMIN role from the last
	// remaining admin user (anti-lockout).
	ErrLastAdmin = errors.New("auth: cannot remove the last admin")
	// ErrProtectedRoleChange indicates a modification that would strip
	// essential privileges from the ADMIN role.
	ErrProtectedRoleChange = errors.New("auth: protected role change")
)

// Config configures the authentication service.
type Config struct {
	// Provider credentials; an empty client ID disables that provider.
	GoogleClientID      string
	GoogleClientSecret  string
	DiscordClientID     string
	DiscordClientSecret string
	// PublicBaseURL anchors the registered redirect URIs
	// (<base>/api/v1/auth/<provider>/callback).
	PublicBaseURL string
	// CookieSecret is the key material for the AEAD cookie sealer and
	// (via a purpose-separated HKDF derivation) the HS256 access-token
	// signing key.
	CookieSecret string
	// CookieSecure and CookieSameSite control the auth cookie flags.
	CookieSecure   bool
	CookieSameSite string
	// AccessTokenTTL and RefreshTokenTTL default to the package
	// constants when zero.
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	// HTTPClient and Now are injectable for tests; nil falls back to a
	// timeout-bound client and time.Now.
	HTTPClient *http.Client
	Now        func() time.Time

	// Test seams: override provider endpoints (empty = production).
	GoogleDiscoveryURL string
	DiscordAPIBaseURL  string
}

// Service orchestrates the internal-account authentication flows: OIDC
// provider callbacks (login and link intents), the internal access JWT
// and rotating refresh token session, and global RBAC.
type Service struct {
	providers   map[string]provider
	accounts    AccountStore
	tokens      RefreshTokenStore
	permissions PermissionStore
	sealer      *Sealer
	signer      *AccessTokenSigner
	opts        cookieOptions
	logger      *slog.Logger
	now         func() time.Time

	accessTTL  time.Duration
	refreshTTL time.Duration
}

// NewService builds the authentication service. At least one provider must
// be configured for the login flow to be useful, but construction succeeds
// with none so the router can answer 501 instead of crashing.
func NewService(cfg Config, accounts AccountStore, tokens RefreshTokenStore, permissions PermissionStore, logger *slog.Logger) (*Service, error) {
	if accounts == nil {
		return nil, errors.New("auth: account store is required")
	}
	if tokens == nil {
		return nil, errors.New("auth: refresh token store is required")
	}
	if permissions == nil {
		return nil, errors.New("auth: permission store is required")
	}
	sealer, err := NewSealer(cfg.CookieSecret)
	if err != nil {
		return nil, err
	}
	signer, err := NewAccessTokenSigner(cfg.CookieSecret)
	if err != nil {
		return nil, err
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultProviderTimeout}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	accessTTL := cfg.AccessTokenTTL
	if accessTTL <= 0 {
		accessTTL = DefaultAccessTokenTTL
	}
	refreshTTL := cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = DefaultRefreshTokenTTL
	}
	s := &Service{
		providers:   make(map[string]provider, 2),
		accounts:    accounts,
		tokens:      tokens,
		permissions: permissions,
		sealer:      sealer,
		signer:      signer,
		opts:        cookieOptions{secure: cfg.CookieSecure, sameSite: parseSameSite(cfg.CookieSameSite)},
		logger:      logger,
		now:         now,
		accessTTL:   accessTTL,
		refreshTTL:  refreshTTL,
	}
	if cfg.GoogleClientID != "" {
		s.providers[ProviderGoogle] = newGoogleProvider(cfg.GoogleClientID, cfg.GoogleClientSecret,
			cfg.PublicBaseURL, httpClient, now, cfg.GoogleDiscoveryURL)
	}
	if cfg.DiscordClientID != "" {
		s.providers[ProviderDiscord] = newDiscordProvider(cfg.DiscordClientID, cfg.DiscordClientSecret,
			cfg.PublicBaseURL, httpClient, now, cfg.DiscordAPIBaseURL)
	}
	return s, nil
}

// newServiceWithProviders builds a service around explicit provider
// instances; it is used by tests to inject fakes.
func newServiceWithProviders(providers map[string]provider, accounts AccountStore, tokens RefreshTokenStore, permissions PermissionStore, cookieSecret string, now func() time.Time, logger *slog.Logger) (*Service, error) {
	s, err := NewService(Config{CookieSecret: cookieSecret, Now: now}, accounts, tokens, permissions, logger)
	if err != nil {
		return nil, err
	}
	s.providers = providers
	return s, nil
}

// parseSameSite maps the configured string onto http.SameSite, defaulting
// to Lax.
func parseSameSite(value string) http.SameSite {
	switch value {
	case "Strict":
		return http.SameSiteStrictMode
	case "None":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

// provider resolves a configured provider by name.
func (s *Service) provider(name string) (provider, error) {
	if domain.ValidateProvider(name) != nil {
		return nil, ErrUnknownProvider
	}
	p, ok := s.providers[name]
	if !ok {
		return nil, ErrUnknownProvider
	}
	return p, nil
}

// Enabled reports whether the provider is configured and usable.
func (s *Service) Enabled(name string) bool {
	_, err := s.provider(name)
	return err == nil
}

// LoginTx is the encrypted OAuth transaction kept in the short-lived
// transaction cookie between the login/link redirect and the callback.
type LoginTx struct {
	Provider  string `json:"provider"`
	State     string `json:"state"`
	Verifier  string `json:"verifier"`
	Nonce     string `json:"nonce,omitempty"`   // Google OIDC only
	Intent    string `json:"intent"`            // IntentLogin or IntentLink
	UserID    int64  `json:"user_id,omitempty"` // link intent only
	ReturnTo  string `json:"return_to"`
	CreatedAt int64  `json:"created_at"`
}

// BeginLogin creates the encrypted transaction cookie for an unauthenticated
// login and returns the provider authorization URL to redirect the browser
// to.
func (s *Service) BeginLogin(ctx context.Context, providerName, returnTo string) (string, *http.Cookie, error) {
	returnTo, err := domain.ValidateReturnTo(returnTo)
	if err != nil {
		return "", nil, err
	}
	return s.beginFlow(providerName, LoginTx{Intent: IntentLogin, ReturnTo: returnTo})
}

// BeginLink creates the encrypted transaction cookie for linking an
// external identity to an authenticated account. The callback for a link
// transaction redirects to the account page, never to a provider-chosen
// path.
func (s *Service) BeginLink(ctx context.Context, userID int64, providerName string) (string, *http.Cookie, error) {
	if userID <= 0 {
		return "", nil, ErrUserNotFound
	}
	return s.beginFlow(providerName, LoginTx{
		Intent:   IntentLink,
		UserID:   userID,
		ReturnTo: "/account",
	})
}

// beginFlow is the shared start of both flows: it validates the provider,
// generates state/verifier/nonce, seals the transaction cookie, and builds
// the provider authorization URL.
func (s *Service) beginFlow(providerName string, tx LoginTx) (string, *http.Cookie, error) {
	p, err := s.provider(providerName)
	if err != nil {
		return "", nil, err
	}
	state, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	verifier, err := NewCodeVerifier()
	if err != nil {
		return "", nil, err
	}
	nonce := ""
	if providerName == ProviderGoogle {
		nonce, err = randomToken(32)
		if err != nil {
			return "", nil, err
		}
	}
	tx.Provider = providerName
	tx.State = state
	tx.Verifier = verifier
	tx.Nonce = nonce
	tx.CreatedAt = s.now().Unix()

	sealed, err := s.sealer.Seal(tx)
	if err != nil {
		return "", nil, err
	}
	authURL, err := p.AuthCodeURL(state, nonce, CodeChallengeS256(verifier))
	if err != nil {
		return "", nil, err
	}
	cookie := &http.Cookie{
		Name:     TxCookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(TxCookieMaxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}
	return authURL, cookie, nil
}

// CallbackResult is the outcome of a provider callback.
type CallbackResult struct {
	// Redirect is the relative path the browser should be sent to.
	Redirect string
	// AccessCookie and RefreshCookie are set only on full success; an
	// unverified account or a rejected link yields neither.
	AccessCookie  *http.Cookie
	RefreshCookie *http.Cookie
	CSRFCookie    *http.Cookie
	// ClearCookies always includes the expired transaction cookie.
	ClearCookies []*http.Cookie
}

// CompleteCallback validates the provider callback: it verifies the
// encrypted transaction (state, PKCE verifier, nonce, age), exchanges the
// code, and enforces the provider's verified-account check. Depending on
// the transaction intent it then either signs the user into (or registers)
// the associated internal account and issues the internal credential
// cookies, or attaches the verified external identity to the
// authenticated account from the transaction.
func (s *Service) CompleteCallback(ctx context.Context, providerName string, query url.Values, txCookie *http.Cookie) (CallbackResult, error) {
	result := CallbackResult{
		ClearCookies: []*http.Cookie{expiredCookie(TxCookieName, s.opts, true)},
	}
	p, err := s.provider(providerName)
	if err != nil {
		return result, err
	}

	// The provider reports user denial (or its own failure) via `error`.
	// The transaction cookie is still present on provider error
	// responses, so its intent decides where the browser goes back to.
	if query.Get("error") != "" {
		result.Redirect = "/login?error=access_denied"
		if txCookie != nil && txCookie.Value != "" {
			var tx LoginTx
			if s.sealer.Open(txCookie.Value, &tx) == nil && tx.Intent == IntentLink {
				result.Redirect = "/account?error=access_denied"
			}
		}
		return result, nil
	}

	if txCookie == nil || txCookie.Value == "" {
		return result, ErrInvalidState
	}
	var tx LoginTx
	if err := s.sealer.Open(txCookie.Value, &tx); err != nil {
		return result, ErrInvalidState
	}
	if tx.Provider != providerName {
		return result, ErrInvalidState
	}
	if s.now().Unix()-tx.CreatedAt > int64(TxCookieMaxAge.Seconds()) {
		return result, ErrInvalidState
	}
	if err := ValidateCodeVerifier(tx.Verifier); err != nil {
		return result, ErrInvalidState
	}
	if query.Get("state") == "" ||
		subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(tx.State)) != 1 {
		return result, ErrInvalidState
	}
	code := query.Get("code")
	if code == "" {
		return result, ErrInvalidState
	}

	// The provider proves the external identity; tokens are discarded
	// right after the verified profile is extracted.
	profile, err := p.ExchangeCode(ctx, code, tx.Verifier, tx.Nonce)
	if err != nil {
		if errors.Is(err, ErrUnverified) {
			if tx.Intent == IntentLink {
				result.Redirect = "/account?error=unverified_account"
			} else {
				result.Redirect = "/login?error=unverified_account"
			}
			return result, nil
		}
		return result, err
	}

	if tx.Intent == IntentLink {
		return s.completeLink(ctx, result, tx, providerName, profile)
	}
	return s.completeLogin(ctx, result, tx, providerName, profile)
}

// completeLink attaches a verified external identity to the account stored
// in the transaction. Every rejection path leaves the database untouched.
func (s *Service) completeLink(ctx context.Context, result CallbackResult, tx LoginTx, providerName string, profile *Profile) (CallbackResult, error) {
	// The authenticated account must still exist (the session could have
	// been deleted while the provider round-trip was in flight).
	if _, err := s.accounts.GetUserByID(ctx, tx.UserID); err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			result.Redirect = "/login?error=session_expired"
			return result, nil
		}
		return result, fmt.Errorf("%w: load linking account: %v", ErrInternal, err)
	}

	// An external identity belongs to at most one account, ever.
	if _, err := s.accounts.FindIdentity(ctx, providerName, profile.ProviderUserID); err == nil {
		result.Redirect = "/account?error=identity_already_linked"
		return result, nil
	} else if !errors.Is(err, domain.ErrIdentityNotFound) {
		return result, fmt.Errorf("%w: look up identity: %v", ErrInternal, err)
	}

	// An account links at most one identity per provider.
	if _, err := s.accounts.FindUserIdentity(ctx, tx.UserID, providerName); err == nil {
		result.Redirect = "/account?error=provider_already_linked"
		return result, nil
	} else if !errors.Is(err, domain.ErrIdentityNotFound) {
		return result, fmt.Errorf("%w: look up account identity: %v", ErrInternal, err)
	}

	if err := s.accounts.AddIdentity(ctx, tx.UserID, providerName, profile.ProviderUserID); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			// Lost a race with a concurrent link of the same identity.
			result.Redirect = "/account?error=identity_already_linked"
			return result, nil
		}
		return result, fmt.Errorf("%w: link identity: %v", ErrInternal, err)
	}
	result.Redirect = "/account?linked=" + url.QueryEscape(providerName)
	return result, nil
}

// completeLogin signs the user into the account associated with the
// external identity, registering a new internal account when the identity
// is unlinked.
func (s *Service) completeLogin(ctx context.Context, result CallbackResult, tx LoginTx, providerName string, profile *Profile) (CallbackResult, error) {
	identity, err := s.accounts.FindIdentity(ctx, providerName, profile.ProviderUserID)
	switch {
	case err == nil:
		user, uerr := s.accounts.GetUserByID(ctx, identity.UserID)
		if uerr != nil {
			return result, fmt.Errorf("%w: load linked account: %v", ErrInternal, uerr)
		}
		if err := s.issueCredentials(ctx, &result, user.ID); err != nil {
			return result, err
		}
		// Defense in depth: re-validate the stored return path.
		redirect, verr := domain.ValidateReturnTo(tx.ReturnTo)
		if verr != nil {
			redirect = "/"
		}
		result.Redirect = redirect
		return result, nil
	case !errors.Is(err, domain.ErrIdentityNotFound):
		return result, fmt.Errorf("%w: look up identity: %v", ErrInternal, err)
	}

	// Unlinked identity: register a new internal account atomically with
	// its first identity, using a random combinatorial avatar.
	avatarCfg, err := avatar.Random()
	if err != nil {
		return result, fmt.Errorf("%w: generate avatar: %v", ErrInternal, err)
	}
	avatarJSON, err := avatar.MarshalJSONString(avatarCfg)
	if err != nil {
		return result, fmt.Errorf("%w: encode avatar: %v", ErrInternal, err)
	}
	user, created, err := s.accounts.CreateUserWithIdentity(ctx, providerName, profile.ProviderUserID,
		safeDisplayName(providerName, profile.DisplayName), avatarJSON)
	if err != nil {
		return result, fmt.Errorf("%w: register account: %v", ErrInternal, err)
	}
	if err := s.issueCredentials(ctx, &result, user.ID); err != nil {
		return result, err
	}
	// Newly registered accounts land on the account page (onboarding)
	// unless the flow carried an explicit return path.
	if created && tx.ReturnTo == "/" {
		result.Redirect = "/account?welcome=1"
		return result, nil
	}
	redirect, verr := domain.ValidateReturnTo(tx.ReturnTo)
	if verr != nil {
		redirect = "/"
	}
	result.Redirect = redirect
	return result, nil
}

// safeDisplayName returns the provider-provided name when it passes the
// account display-name rules, or a provider-specific fallback. Provider
// names can carry characters the account charset forbids (emoji, angle
// brackets, excessive length), so they are never trusted blindly.
func safeDisplayName(providerName, candidate string) string {
	if name, err := domain.ValidateDisplayName(candidate); err == nil {
		return name
	}
	if providerName == ProviderGoogle {
		return "Google User"
	}
	return "Discord User"
}

// issueCredentials mints the internal access JWT and a fresh rotating
// refresh token for the account, plus a double-submit CSRF token, and
// attaches all three to the callback result.
func (s *Service) issueCredentials(ctx context.Context, result *CallbackResult, userID int64) error {
	access, refresh, err := s.issueTokenPair(ctx, userID)
	if err != nil {
		return err
	}
	result.AccessCookie = access
	result.RefreshCookie = refresh
	csrfToken, err := randomToken(32)
	if err != nil {
		return fmt.Errorf("%w: generate csrf token: %v", ErrInternal, err)
	}
	// The CSRF cookie is intentionally readable by the web UI so it can be
	// mirrored into the X-CSRF-Token header (double-submit pattern).
	result.CSRFCookie = &http.Cookie{
		Name:     CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		MaxAge:   int(s.refreshTTL.Seconds()),
		HttpOnly: false,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}
	return nil
}

// issueTokenPair signs a fresh access JWT and creates a new opaque refresh
// token (stored hashed), returning both cookies.
func (s *Service) issueTokenPair(ctx context.Context, userID int64) (*http.Cookie, *http.Cookie, error) {
	now := s.now()
	accessToken, err := s.signer.Sign(userID, now, s.accessTTL)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: sign access token: %v", ErrInternal, err)
	}
	refreshToken, err := randomToken(32)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: generate refresh token: %v", ErrInternal, err)
	}
	if err := s.tokens.CreateRefreshToken(ctx, userID, HashRefreshToken(refreshToken),
		now.Add(s.refreshTTL)); err != nil {
		return nil, nil, fmt.Errorf("%w: store refresh token: %v", ErrInternal, err)
	}
	access := &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    accessToken,
		Path:     "/",
		MaxAge:   int(s.accessTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}
	refresh := &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    refreshToken,
		Path:     "/",
		MaxAge:   int(s.refreshTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}
	return access, refresh, nil
}

// Session is the authenticated state derived from the internal credentials.
// It carries only the internal user ID; the profile is loaded on demand so
// edits are always reflected immediately.
type Session struct {
	UserID int64
}

// Authenticate validates the internal credentials of a request. A valid,
// unexpired access JWT authenticates the request on its own. When the
// access JWT is missing, expired, or invalid and a valid, unrevoked,
// unexpired refresh token is present, the refresh token is rotated (the
// old row is revoked, a new one is issued) and both cookies are returned
// for the caller to set, continuing the request transparently. Revoked,
// expired, or unknown refresh tokens yield ErrUnauthenticated and callers
// must clear the auth cookies.
func (s *Service) Authenticate(ctx context.Context, r *http.Request) (*Session, []*http.Cookie, error) {
	if cookie, err := r.Cookie(AccessTokenCookieName); err == nil && cookie.Value != "" {
		userID, err := s.signer.Verify(cookie.Value, s.now())
		if err == nil {
			return &Session{UserID: userID}, nil, nil
		}
		// Expired or tampered: fall through to refresh rotation.
	}
	cookie, err := r.Cookie(RefreshTokenCookieName)
	if err != nil || cookie.Value == "" {
		return nil, nil, ErrUnauthenticated
	}
	userID, err := s.tokens.ConsumeRefreshToken(ctx, HashRefreshToken(cookie.Value), s.now())
	if err != nil {
		if errors.Is(err, domain.ErrTokenInvalid) {
			return nil, nil, ErrUnauthenticated
		}
		return nil, nil, fmt.Errorf("%w: consume refresh token: %v", ErrInternal, err)
	}
	// The old refresh token is now revoked; rotate by issuing a fresh
	// pair and handing both cookies back for this very request.
	access, refresh, err := s.issueTokenPair(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	return &Session{UserID: userID}, []*http.Cookie{access, refresh}, nil
}

// UserActive reports whether the internal account still exists. The auth
// middleware calls it after every successful JWT validation so account
// deletion invalidates sessions immediately, even while an access JWT is
// technically unexpired.
func (s *Service) UserActive(ctx context.Context, userID int64) error {
	_, err := s.accounts.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, domain.ErrUserNotFound) {
			return ErrUnauthenticated
		}
		return fmt.Errorf("%w: load user: %v", ErrInternal, err)
	}
	return nil
}

// ClearCookies returns the cookies that remove all auth state. They are
// applied on logout and on any authentication failure.
func (s *Service) ClearCookies() []*http.Cookie {
	return []*http.Cookie{
		expiredCookie(AccessTokenCookieName, s.opts, true),
		expiredCookie(RefreshTokenCookieName, s.opts, true),
		expiredCookie(CSRFCookieName, s.opts, false),
	}
}

// Logout revokes the current refresh token in the database (best effort:
// a revocation failure is logged, never leaks the token, and never blocks
// clearing the browser's cookies) and returns the cookies to clear.
func (s *Service) Logout(ctx context.Context, r *http.Request) ([]*http.Cookie, error) {
	if cookie, err := r.Cookie(RefreshTokenCookieName); err == nil && cookie.Value != "" {
		if err := s.tokens.RevokeRefreshToken(ctx, HashRefreshToken(cookie.Value)); err != nil {
			// Best effort: log the failure class, never the token.
			s.logger.Warn("refresh_token_revocation_failed", "error", err)
		}
	}
	return s.ClearCookies(), nil
}

// ProfileView is the caller-facing account profile: the editable display
// name, the validated avatar configuration, the UI preferences, and the
// linked providers.
type ProfileView struct {
	UserID          int64
	DisplayName     string
	AvatarConfig    avatar.Config
	ThemePreference string
	Language        string
	LinkedProviders []string
	Roles           []string
	UpdatedAt       time.Time
}

// Profile loads the current profile of an account.
func (s *Service) Profile(ctx context.Context, userID int64) (*ProfileView, error) {
	user, err := s.accounts.GetUserByID(ctx, userID)
	if err != nil {
		return nil, mapStoreError(err)
	}
	identities, err := s.accounts.ListIdentities(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: list identities: %v", ErrInternal, err)
	}
	roles, err := s.permissions.ListUserRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: list user roles: %v", ErrInternal, err)
	}
	return buildProfileView(user, identities, roles), nil
}

// AccountUpdate is the complete editable profile applied by UpdateAccount.
// The caller merges omitted fields with the account's current values; all
// fields are validated here against their catalogs.
type AccountUpdate struct {
	DisplayName     string
	AvatarConfig    avatar.Config
	ThemePreference string
	Language        string
}

// UpdateAccount validates and persists the editable profile fields (in a
// single atomic UPDATE), then returns the refreshed profile.
func (s *Service) UpdateAccount(ctx context.Context, userID int64, update AccountUpdate) (*ProfileView, error) {
	name, err := domain.ValidateDisplayName(update.DisplayName)
	if err != nil {
		return nil, err
	}
	if err := avatar.Validate(update.AvatarConfig); err != nil {
		return nil, err
	}
	if err := domain.ValidateThemePreference(update.ThemePreference); err != nil {
		return nil, err
	}
	// Languages are extensible: the i18n registry is the single source of
	// truth for the allowed set.
	if !i18n.Exists(update.Language) {
		return nil, domain.ErrInvalidLanguage
	}
	encoded, err := avatar.MarshalJSONString(update.AvatarConfig)
	if err != nil {
		return nil, fmt.Errorf("%w: encode avatar: %v", ErrInternal, err)
	}
	user, err := s.accounts.UpdateUserProfile(ctx, userID, domain.UserProfile{
		DisplayName:       name,
		AvatarConfig:      encoded,
		ThemePreference:   update.ThemePreference,
		PreferredLanguage: update.Language,
	})
	if err != nil {
		return nil, mapStoreError(err)
	}
	identities, err := s.accounts.ListIdentities(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: list identities: %v", ErrInternal, err)
	}
	roles, err := s.permissions.ListUserRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: list user roles: %v", ErrInternal, err)
	}
	return buildProfileView(user, identities, roles), nil
}

// DeleteAccount removes the account; the database cascades remove its
// identities and refresh tokens. The caller is responsible for clearing
// the auth cookies.
func (s *Service) DeleteAccount(ctx context.Context, userID int64) error {
	if err := s.accounts.DeleteUser(ctx, userID); err != nil {
		return mapStoreError(err)
	}
	return nil
}

// LinkProvider attaches a verified external identity to an account. It
// rejects when the identity is already linked to any account
// (ErrIdentityAlreadyLinked) or when the account already links the
// provider (ErrProviderAlreadyLinked). The database UNIQUE constraints
// remain the final guard against races.
func (s *Service) LinkProvider(ctx context.Context, userID int64, providerName, providerUserID string) error {
	if err := domain.ValidateProvider(providerName); err != nil {
		return ErrUnknownProvider
	}
	if _, err := s.accounts.FindIdentity(ctx, providerName, providerUserID); err == nil {
		return ErrIdentityAlreadyLinked
	} else if !errors.Is(err, domain.ErrIdentityNotFound) {
		return fmt.Errorf("%w: look up identity: %v", ErrInternal, err)
	}
	if _, err := s.accounts.FindUserIdentity(ctx, userID, providerName); err == nil {
		return ErrProviderAlreadyLinked
	} else if !errors.Is(err, domain.ErrIdentityNotFound) {
		return fmt.Errorf("%w: look up account identity: %v", ErrInternal, err)
	}
	if err := s.accounts.AddIdentity(ctx, userID, providerName, providerUserID); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return ErrIdentityAlreadyLinked
		}
		return fmt.Errorf("%w: link identity: %v", ErrInternal, err)
	}
	return nil
}

// UnlinkProvider removes one provider identity from an account. Removing
// the last remaining identity is rejected with ErrLastIdentity so accounts
// can never be orphaned.
func (s *Service) UnlinkProvider(ctx context.Context, userID int64, providerName string) error {
	if err := domain.ValidateProvider(providerName); err != nil {
		return ErrUnknownProvider
	}
	identities, err := s.accounts.ListIdentities(ctx, userID)
	if err != nil {
		return fmt.Errorf("%w: list identities: %v", ErrInternal, err)
	}
	found := false
	for _, identity := range identities {
		if identity.Provider == providerName {
			found = true
			break
		}
	}
	if !found {
		return domain.ErrIdentityNotFound
	}
	if len(identities) <= 1 {
		return ErrLastIdentity
	}
	if err := s.accounts.RemoveIdentity(ctx, userID, providerName); err != nil {
		if errors.Is(err, domain.ErrIdentityNotFound) {
			return domain.ErrIdentityNotFound
		}
		return fmt.Errorf("%w: unlink identity: %v", ErrInternal, err)
	}
	return nil
}

// UserAvatarConfig loads the stored combinatorial avatar of an account.
// A corrupt stored configuration degrades to the default avatar instead of
// breaking the endpoint.
func (s *Service) UserAvatarConfig(ctx context.Context, userID int64) (avatar.Config, error) {
	user, err := s.accounts.GetUserByID(ctx, userID)
	if err != nil {
		return avatar.Config{}, mapStoreError(err)
	}
	cfg, err := avatar.ParseJSON([]byte(user.AvatarConfig))
	if err != nil {
		s.logger.Warn("avatar_config_invalid", "user_id", userID, "error", err)
		return avatar.Default(), nil
	}
	return cfg, nil
}

// buildProfileView assembles the caller-facing profile, decoding the stored
// avatar configuration (a corrupt value degrades to the default).
func buildProfileView(user *domain.User, identities []domain.UserIdentity, roles []domain.UserRole) *ProfileView {
	cfg, err := avatar.ParseJSON([]byte(user.AvatarConfig))
	if err != nil {
		cfg = avatar.Default()
	}
	providers := make([]string, 0, len(identities))
	for _, identity := range identities {
		providers = append(providers, identity.Provider)
	}
	roleCodes := make([]string, 0, len(roles))
	for _, role := range roles {
		roleCodes = append(roleCodes, role.RoleCode)
	}
	return &ProfileView{
		UserID:          user.ID,
		DisplayName:     user.DisplayName,
		AvatarConfig:    cfg,
		ThemePreference: user.ThemePreference,
		Language:        user.PreferredLanguage,
		LinkedProviders: providers,
		Roles:           roleCodes,
		UpdatedAt:       user.UpdatedAt,
	}
}

// mapStoreError translates storage sentinels onto auth sentinels.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, domain.ErrUserNotFound):
		return ErrUserNotFound
	default:
		return fmt.Errorf("%w: %v", ErrInternal, err)
	}
}

// --- RBAC service methods -------------------------------------------------
//
// Every role mutation is audit-logged through slog with zero-PII fields
// only: the action, the actor's internal user ID, and the target role or
// user ID. Effective permissions are always read fresh from the store, so
// revocations take effect on the very next request.

// audit emits a zero-PII RBAC audit event.
func (s *Service) audit(action string, actorID int64, keysAndArgs ...any) {
	args := make([]any, 0, len(keysAndArgs)+2)
	args = append(args, "action", action, "actor_user_id", actorID)
	args = append(args, keysAndArgs...)
	s.logger.Info("rbac_audit", args...)
}

// ListPermissions returns the full permission catalog.
func (s *Service) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	permissions, err := s.permissions.ListPermissions(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: list permissions: %v", ErrInternal, err)
	}
	return permissions, nil
}

// ListRoles returns every role with its permissions and user count.
func (s *Service) ListRoles(ctx context.Context) ([]domain.RoleDetail, error) {
	roles, err := s.permissions.ListRolesDetailed(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: list roles: %v", ErrInternal, err)
	}
	return roles, nil
}

// GetRoleDetail loads one role enriched with its permission codes and
// assigned user count.
func (s *Service) GetRoleDetail(ctx context.Context, id int64) (*domain.RoleDetail, error) {
	role, err := s.permissions.GetRole(ctx, id)
	if err != nil {
		return nil, mapStoreRoleError(err)
	}
	permissions, err := s.permissions.ListRolePermissions(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%w: list role permissions: %v", ErrInternal, err)
	}
	userCount, err := s.permissions.CountRoleUsers(ctx, role.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: count role users: %v", ErrInternal, err)
	}
	return &domain.RoleDetail{Role: *role, Permissions: permissions, UserCount: userCount}, nil
}

// CreateRole validates and creates a role, then audit-logs the change.
func (s *Service) CreateRole(ctx context.Context, input RoleInput, actorID int64) (*domain.Role, error) {
	code, err := domain.ValidateRoleCode(input.Code)
	if err != nil {
		return nil, err
	}
	name, err := domain.ValidateRoleName(input.Name)
	if err != nil {
		return nil, err
	}
	description, err := domain.ValidateRoleDescription(input.Description)
	if err != nil {
		return nil, err
	}
	role, err := s.permissions.CreateRole(ctx, code, name, description, input.Priority, input.Permissions)
	if err != nil {
		return nil, mapStoreRoleError(err)
	}
	s.audit("role_created", actorID, "role_id", role.ID, "role_code", role.Code)
	return role, nil
}

// UpdateRole validates and applies a role update. The ADMIN role is
// protected: it must always retain the essential role-management and
// role-assignment permissions (anti-lockout).
func (s *Service) UpdateRole(ctx context.Context, id int64, input RoleInput, actorID int64) (*domain.Role, error) {
	name, err := domain.ValidateRoleName(input.Name)
	if err != nil {
		return nil, err
	}
	description, err := domain.ValidateRoleDescription(input.Description)
	if err != nil {
		return nil, err
	}
	// Anti-lockout: the ADMIN role may never lose ROLE_UPDATE or
	// USER_ASSIGN_ROLE, otherwise the last admin could permanently lock
	// everyone out of role management.
	existing, err := s.permissions.GetRole(ctx, id)
	if err != nil {
		return nil, mapStoreRoleError(err)
	}
	if existing.Code == RoleAdminCode {
		granted := make(map[string]bool, len(input.Permissions))
		for _, code := range input.Permissions {
			granted[code] = true
		}
		for _, essential := range adminEssentialPermissions {
			if !granted[essential] {
				return nil, ErrProtectedRoleChange
			}
		}
	}
	role, err := s.permissions.UpdateRole(ctx, id, name, description, input.Priority, input.Permissions)
	if err != nil {
		return nil, mapStoreRoleError(err)
	}
	s.audit("role_updated", actorID, "role_id", role.ID, "role_code", role.Code)
	return role, nil
}

// DeleteRole removes a non-system, unassigned role and audit-logs it.
func (s *Service) DeleteRole(ctx context.Context, id int64, actorID int64) error {
	role, err := s.permissions.GetRole(ctx, id)
	if err != nil {
		return mapStoreRoleError(err)
	}
	if err := s.permissions.DeleteRole(ctx, id); err != nil {
		return mapStoreRoleError(err)
	}
	s.audit("role_deleted", actorID, "role_id", id, "role_code", role.Code)
	return nil
}

// SearchUsers performs a paginated, case-insensitive user search. The
// page and size are clamped to safe bounds.
func (s *Service) SearchUsers(ctx context.Context, query string, page, size int) ([]domain.User, int, error) {
	if page < 0 {
		page = 0
	}
	if size <= 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	users, total, err := s.permissions.SearchUsers(ctx, query, page, size)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: search users: %v", ErrInternal, err)
	}
	return users, total, nil
}

// UserRoles returns the global role assignments of a user.
func (s *Service) UserRoles(ctx context.Context, userID int64) ([]domain.UserRole, error) {
	roles, err := s.permissions.ListUserRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: list user roles: %v", ErrInternal, err)
	}
	return roles, nil
}

// EffectivePermissions returns the user's effective global permissions.
func (s *Service) EffectivePermissions(ctx context.Context, userID int64) ([]string, error) {
	permissions, err := s.permissions.EffectivePermissions(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: effective permissions: %v", ErrInternal, err)
	}
	return permissions, nil
}

// HasPermission reports whether the user's effective permissions include
// the given code. It is the single check behind RequirePermission.
func (s *Service) HasPermission(ctx context.Context, userID int64, code string) (bool, error) {
	allowed, err := s.permissions.HasPermission(ctx, userID, code)
	if err != nil {
		return false, fmt.Errorf("%w: has permission: %v", ErrInternal, err)
	}
	return allowed, nil
}

// SetUserRoles replaces the global role assignments of a user. It refuses
// to strip the ADMIN role from the last remaining admin user
// (ErrLastAdmin) so the service can never be locked out of role
// management.
func (s *Service) SetUserRoles(ctx context.Context, userID int64, roleIDs []int64, actorID int64) error {
	if _, err := s.accounts.GetUserByID(ctx, userID); err != nil {
		return mapStoreError(err)
	}
	// Resolve the role codes of the requested set (also validates that
	// every role exists).
	willHaveAdmin := false
	for _, roleID := range roleIDs {
		role, err := s.permissions.GetRole(ctx, roleID)
		if err != nil {
			return mapStoreRoleError(err)
		}
		if role.Code == RoleAdminCode {
			willHaveAdmin = true
		}
	}
	current, err := s.permissions.ListUserRoles(ctx, userID)
	if err != nil {
		return fmt.Errorf("%w: list user roles: %v", ErrInternal, err)
	}
	hasAdmin := false
	for _, assignment := range current {
		if assignment.RoleCode == RoleAdminCode {
			hasAdmin = true
			break
		}
	}
	if hasAdmin && !willHaveAdmin {
		admins, err := s.permissions.CountUsersWithRole(ctx, RoleAdminCode)
		if err != nil {
			return fmt.Errorf("%w: count admins: %v", ErrInternal, err)
		}
		if admins <= 1 {
			return ErrLastAdmin
		}
	}
	if err := s.permissions.SetUserRoles(ctx, userID, roleIDs, actorID); err != nil {
		return mapStoreRoleError(err)
	}
	s.audit("user_roles_updated", actorID, "target_user_id", userID, "role_count", len(roleIDs))
	return nil
}

// mapStoreRoleError translates RBAC storage sentinels onto auth errors.
func mapStoreRoleError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, domain.ErrRoleNotFound):
		return ErrRoleNotFound
	case errors.Is(err, domain.ErrRoleCodeExists):
		return ErrRoleCodeExists
	case errors.Is(err, domain.ErrSystemRole):
		return ErrSystemRole
	case errors.Is(err, domain.ErrRoleInUse):
		return ErrRoleInUse
	case errors.Is(err, domain.ErrUnknownPermission):
		return ErrUnknownPermission
	case errors.Is(err, domain.ErrLastAdmin):
		return ErrLastAdmin
	default:
		return fmt.Errorf("%w: %v", ErrInternal, err)
	}
}

// expiredCookie builds a cookie that immediately deletes its counterpart.
func expiredCookie(name string, opts cookieOptions, httpOnly bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: httpOnly,
		Secure:   opts.secure,
		SameSite: opts.sameSite,
	}
}
