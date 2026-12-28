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

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// UserStore persists the minimal user profile during login. Implementations
// must not store provider tokens, emails, or admin flags.
type UserStore interface {
	UpsertUser(ctx context.Context, provider, providerUserID, displayName, avatarURL string) (*domain.User, error)
}

// Defaults for the authentication service.
const (
	defaultRefreshMargin   = time.Minute
	defaultProviderTimeout = 15 * time.Second
	revokeTimeout          = 5 * time.Second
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
	// CookieSecret is the key material for the AEAD cookie sealer.
	CookieSecret string
	// CookieSecure and CookieSameSite control the auth cookie flags.
	CookieSecure   bool
	CookieSameSite string
	// RefreshMargin triggers a refresh when a token expires within this
	// window. RefreshInterval proactively refreshes sessions older than
	// this duration when a refresh token exists; zero disables it.
	RefreshMargin   time.Duration
	RefreshInterval time.Duration
	// HTTPClient and Now are injectable for tests; nil falls back to a
	// timeout-bound client and time.Now.
	HTTPClient *http.Client
	Now        func() time.Time

	// Test seams: override provider endpoints (empty = production).
	GoogleDiscoveryURL string
	GoogleRevokeURL    string
	DiscordAPIBaseURL  string
}

// Service orchestrates the stateless OIDC/OAuth2 flows for both providers.
type Service struct {
	providers map[string]provider
	users     UserStore
	sealer    *Sealer
	opts      cookieOptions
	logger    *slog.Logger
	now       func() time.Time

	refreshMargin   time.Duration
	refreshInterval time.Duration
}

// NewService builds the authentication service. At least one provider must
// be configured for the service to be useful, but construction succeeds
// with none so the router can answer 501 instead of crashing.
func NewService(cfg Config, users UserStore, logger *slog.Logger) (*Service, error) {
	if users == nil {
		return nil, errors.New("auth: user store is required")
	}
	sealer, err := NewSealer(cfg.CookieSecret)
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
	s := &Service{
		providers:       make(map[string]provider, 2),
		users:           users,
		sealer:          sealer,
		opts:            cookieOptions{secure: cfg.CookieSecure, sameSite: parseSameSite(cfg.CookieSameSite)},
		logger:          logger,
		now:             now,
		refreshMargin:   cfg.RefreshMargin,
		refreshInterval: cfg.RefreshInterval,
	}
	if s.refreshMargin < 0 {
		s.refreshMargin = 0
	} else if s.refreshMargin == 0 {
		s.refreshMargin = defaultRefreshMargin
	}
	if cfg.GoogleClientID != "" {
		s.providers[ProviderGoogle] = newGoogleProvider(cfg.GoogleClientID, cfg.GoogleClientSecret,
			cfg.PublicBaseURL, httpClient, now, cfg.GoogleDiscoveryURL, cfg.GoogleRevokeURL)
	}
	if cfg.DiscordClientID != "" {
		s.providers[ProviderDiscord] = newDiscordProvider(cfg.DiscordClientID, cfg.DiscordClientSecret,
			cfg.PublicBaseURL, httpClient, now, cfg.DiscordAPIBaseURL)
	}
	return s, nil
}

// newServiceWithProviders builds a service around explicit provider
// instances; it is used by tests to inject fakes.
func newServiceWithProviders(providers map[string]provider, users UserStore, cookieSecret string, refreshInterval time.Duration, now func() time.Time, logger *slog.Logger) (*Service, error) {
	s, err := NewService(Config{
		CookieSecret:    cookieSecret,
		RefreshInterval: refreshInterval,
		Now:             now,
	}, users, logger)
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
// transaction cookie between the login redirect and the callback.
type LoginTx struct {
	Provider  string `json:"provider"`
	State     string `json:"state"`
	Verifier  string `json:"verifier"`
	Nonce     string `json:"nonce,omitempty"` // Google OIDC only
	ReturnTo  string `json:"return_to"`
	CreatedAt int64  `json:"created_at"`
}

// BeginLogin creates the encrypted transaction cookie and returns the
// provider authorization URL to redirect the browser to.
func (s *Service) BeginLogin(ctx context.Context, providerName, returnTo string) (string, *http.Cookie, error) {
	p, err := s.provider(providerName)
	if err != nil {
		return "", nil, err
	}
	returnTo, err = domain.ValidateReturnTo(returnTo)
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
	tx := LoginTx{
		Provider:  providerName,
		State:     state,
		Verifier:  verifier,
		Nonce:     nonce,
		ReturnTo:  returnTo,
		CreatedAt: s.now().Unix(),
	}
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

// LoginResult is the outcome of a provider callback.
type LoginResult struct {
	// Redirect is the relative path the browser should be sent to.
	Redirect string
	// SessionCookie and CSRFCookie are set only on full success; an
	// unverified account yields neither.
	SessionCookie *http.Cookie
	CSRFCookie    *http.Cookie
	// ClearCookies always includes the expired transaction cookie.
	ClearCookies []*http.Cookie
}

// CompleteLogin validates the provider callback: it verifies the encrypted
// transaction (state, PKCE verifier, nonce, age), exchanges the code,
// enforces the provider's verified-account check, upserts the minimal user
// profile, and issues the encrypted session cookies. Unverified accounts
// fail with a redirect to /login?error=unverified_account and no cookies.
func (s *Service) CompleteLogin(ctx context.Context, providerName string, query url.Values, txCookie *http.Cookie) (LoginResult, error) {
	result := LoginResult{
		ClearCookies: []*http.Cookie{expiredCookie(TxCookieName, s.opts, true)},
	}
	p, err := s.provider(providerName)
	if err != nil {
		return result, err
	}

	// The provider reports user denial (or its own failure) via `error`.
	if query.Get("error") != "" {
		result.Redirect = "/login?error=access_denied"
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

	tokens, profile, err := p.ExchangeCode(ctx, code, tx.Verifier, tx.Nonce)
	if err != nil {
		if errors.Is(err, ErrUnverified) {
			result.Redirect = "/login?error=unverified_account"
			return result, nil
		}
		return result, err
	}

	user, err := s.users.UpsertUser(ctx, providerName, profile.ProviderUserID, profile.DisplayName, profile.AvatarURL)
	if err != nil {
		return result, fmt.Errorf("%w: persist user profile: %v", ErrInternal, err)
	}

	payload := sessionPayload{
		UserID:         user.ID,
		Provider:       providerName,
		ProviderUserID: profile.ProviderUserID,
		DisplayName:    user.DisplayName,
		AvatarURL:      user.AvatarURL,
		AccessToken:    tokens.AccessToken,
		IDToken:        tokens.IDToken,
		RefreshToken:   tokens.RefreshToken,
		IssuedAt:       s.now().Unix(),
	}
	if !tokens.ExpiresAt.IsZero() {
		payload.ExpiresAt = tokens.ExpiresAt.Unix()
	}
	sealed, err := s.sealer.Seal(payload)
	if err != nil {
		return result, fmt.Errorf("%w: seal session cookie: %v", ErrInternal, err)
	}
	result.SessionCookie = &http.Cookie{
		Name:     SessionCookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(SessionCookieMaxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}
	csrfToken, err := randomToken(32)
	if err != nil {
		return result, fmt.Errorf("%w: generate csrf token: %v", ErrInternal, err)
	}
	// The CSRF cookie is intentionally readable by the web UI so it can be
	// mirrored into the X-CSRF-Token header (double-submit pattern).
	result.CSRFCookie = &http.Cookie{
		Name:     CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		MaxAge:   int(SessionCookieMaxAge.Seconds()),
		HttpOnly: false,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}

	// Defense in depth: re-validate the stored return path.
	redirect, err := domain.ValidateReturnTo(tx.ReturnTo)
	if err != nil {
		redirect = "/"
	}
	result.Redirect = redirect
	return result, nil
}

// sessionPayload is the encrypted content of the auth session cookie: the
// provider identity, tokens, and expiry metadata that make up the entire
// stateless session.
type sessionPayload struct {
	UserID         int64  `json:"uid"`
	Provider       string `json:"provider"`
	ProviderUserID string `json:"provider_user_id"`
	DisplayName    string `json:"display_name"`
	AvatarURL      string `json:"avatar_url,omitempty"`
	AccessToken    string `json:"access_token,omitempty"`
	IDToken        string `json:"id_token,omitempty"`
	RefreshToken   string `json:"refresh_token,omitempty"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	IssuedAt       int64  `json:"issued_at"`
}

// Session is the authenticated state derived from the session cookie. It
// exposes only the minimal profile; provider tokens stay internal to the
// auth package and are never rendered or logged.
type Session struct {
	UserID         int64
	Provider       string
	ProviderUserID string
	DisplayName    string
	AvatarURL      string
}

// Authenticate decrypts and validates the session cookie. Expired or stale
// credentials are refreshed transparently using the refresh token, and the
// encrypted cookie is rotated when new tokens are issued. When the grant
// was revoked or expired at the provider, or no valid session exists, it
// returns ErrUnauthenticated and callers must clear the auth cookies.
func (s *Service) Authenticate(ctx context.Context, r *http.Request) (*Session, *http.Cookie, error) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, nil, ErrUnauthenticated
	}
	var payload sessionPayload
	if err := s.sealer.Open(cookie.Value, &payload); err != nil {
		return nil, nil, ErrUnauthenticated
	}
	p, err := s.provider(payload.Provider)
	if err != nil {
		return nil, nil, ErrUnauthenticated
	}
	tokens := &Tokens{
		AccessToken:  payload.AccessToken,
		IDToken:      payload.IDToken,
		RefreshToken: payload.RefreshToken,
	}
	if payload.ExpiresAt > 0 {
		tokens.ExpiresAt = time.Unix(payload.ExpiresAt, 0)
	}
	session := sessionFromPayload(&payload)

	now := s.now()
	needRefresh := false
	if err := p.SessionValid(ctx, tokens, now); err != nil {
		needRefresh = true
	} else if payload.ExpiresAt > 0 && time.Unix(payload.ExpiresAt, 0).Before(now.Add(s.refreshMargin)) {
		needRefresh = true
	} else if s.refreshInterval > 0 && payload.RefreshToken != "" &&
		time.Unix(payload.IssuedAt, 0).Before(now.Add(-s.refreshInterval)) {
		needRefresh = true
	}

	if !needRefresh {
		return session, nil, nil
	}
	if payload.RefreshToken == "" {
		return nil, nil, ErrUnauthenticated
	}
	newTokens, err := p.Refresh(ctx, payload.RefreshToken)
	if err != nil {
		// The grant was revoked or expired at the provider: fail cleanly.
		return nil, nil, ErrUnauthenticated
	}
	// Merge the refreshed tokens and rotate the encrypted cookie.
	if newTokens.AccessToken != "" {
		payload.AccessToken = newTokens.AccessToken
	}
	if newTokens.IDToken != "" {
		payload.IDToken = newTokens.IDToken
	}
	if newTokens.RefreshToken != "" {
		payload.RefreshToken = newTokens.RefreshToken
	}
	if !newTokens.ExpiresAt.IsZero() {
		payload.ExpiresAt = newTokens.ExpiresAt.Unix()
	}
	payload.IssuedAt = now.Unix()
	sealed, err := s.sealer.Seal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: seal rotated session cookie: %v", ErrInternal, err)
	}
	rotated := &http.Cookie{
		Name:     SessionCookieName,
		Value:    sealed,
		Path:     "/",
		MaxAge:   int(SessionCookieMaxAge.Seconds()),
		HttpOnly: true,
		Secure:   s.opts.secure,
		SameSite: s.opts.sameSite,
	}
	return sessionFromPayload(&payload), rotated, nil
}

// sessionFromPayload maps the encrypted payload onto a Session.
func sessionFromPayload(p *sessionPayload) *Session {
	return &Session{
		UserID:         p.UserID,
		Provider:       p.Provider,
		ProviderUserID: p.ProviderUserID,
		DisplayName:    p.DisplayName,
		AvatarURL:      p.AvatarURL,
	}
}

// ClearCookies returns the cookies that remove all auth state. They are
// applied on logout and on any authentication failure.
func (s *Service) ClearCookies() []*http.Cookie {
	return []*http.Cookie{
		expiredCookie(SessionCookieName, s.opts, true),
		expiredCookie(CSRFCookieName, s.opts, false),
	}
}

// Logout performs a best-effort revocation of the session's tokens at the
// provider (failures never block logout) and returns the cookies to clear.
func (s *Service) Logout(ctx context.Context, r *http.Request) ([]*http.Cookie, error) {
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		var payload sessionPayload
		if err := s.sealer.Open(cookie.Value, &payload); err == nil {
			if p, err := s.provider(payload.Provider); err == nil {
				token := payload.AccessToken
				if token == "" {
					token = payload.RefreshToken
				}
				revokeCtx, cancel := context.WithTimeout(ctx, revokeTimeout)
				defer cancel()
				if err := p.Revoke(revokeCtx, token); err != nil {
					// Best effort: log the failure class, never the token.
					s.logger.Warn("token_revocation_failed",
						"provider", payload.Provider, "error", err)
				}
			}
		}
	}
	return s.ClearCookies(), nil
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
