package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Default Google OIDC endpoints (overridable for tests).
const (
	defaultGoogleDiscoveryURL = "https://accounts.google.com/.well-known/openid-configuration"
	defaultGoogleIssuer       = "https://accounts.google.com"
	defaultGoogleRevokeURL    = "https://oauth2.googleapis.com/revoke"
	// googleScope requests OIDC identity plus the email_verified claim.
	// Emails themselves are never stored.
	googleScope = "openid email profile"
)

// googleDiscovery is the subset of the Google OIDC discovery document used
// by the service.
type googleDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JwksURI               string `json:"jwks_uri"`
}

// googleProvider implements the Authorization Code Flow against Google's
// OIDC service, including id_token signature verification and refresh.
type googleProvider struct {
	clientID     string
	clientSecret string
	redirectURI  string
	httpClient   *http.Client
	discoveryURL string
	revokeURL    string
	now          func() time.Time

	mu          sync.Mutex
	discovery   *googleDiscovery
	discoveryAt time.Time
	jwks        *jwksCache
}

// newGoogleProvider builds a Google OIDC client. discoveryURL and revokeURL
// fall back to Google's production endpoints when empty.
func newGoogleProvider(clientID, clientSecret, publicBaseURL string, httpClient *http.Client, now func() time.Time, discoveryURL, revokeURL string) *googleProvider {
	if discoveryURL == "" {
		discoveryURL = defaultGoogleDiscoveryURL
	}
	if revokeURL == "" {
		revokeURL = defaultGoogleRevokeURL
	}
	p := &googleProvider{
		clientID:     clientID,
		clientSecret: clientSecret,
		redirectURI:  redirectURIFor(publicBaseURL, ProviderGoogle),
		httpClient:   httpClient,
		discoveryURL: discoveryURL,
		revokeURL:    revokeURL,
		now:          now,
	}
	p.jwks = &jwksCache{client: httpClient, ttl: time.Hour, now: now}
	return p
}

// Name implements provider.
func (p *googleProvider) Name() string { return ProviderGoogle }

// discoveryDoc returns the cached OIDC discovery document, fetching it when
// stale or missing.
func (p *googleProvider) discoveryDoc(ctx context.Context) (*googleDiscovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.discovery != nil && p.now().Sub(p.discoveryAt) < time.Hour {
		return p.discovery, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build discovery request: %v", ErrUpstream, err)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch discovery: %v", ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: discovery status %d", ErrUpstream, resp.StatusCode)
	}
	var doc googleDiscovery
	if err := decodeJSONLimit(resp, &doc); err != nil {
		return nil, err
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JwksURI == "" {
		return nil, fmt.Errorf("%w: discovery document incomplete", ErrUpstream)
	}
	p.jwks.setURL(doc.JwksURI)
	p.discovery = &doc
	p.discoveryAt = p.now()
	return &doc, nil
}

// issuerOf returns the issuer advertised by the discovery document.
func issuerOf(doc *googleDiscovery) string {
	if doc.Issuer != "" {
		return doc.Issuer
	}
	return defaultGoogleIssuer
}

// AuthCodeURL implements provider. Google receives access_type=offline and
// prompt=consent so that a refresh token is issued, enabling transparent
// session refresh and revocation detection.
func (p *googleProvider) AuthCodeURL(state, nonce, codeChallenge string) (string, error) {
	doc, err := p.discoveryDoc(context.Background())
	if err != nil {
		return "", err
	}
	params := url.Values{
		"client_id":             {p.clientID},
		"redirect_uri":          {p.redirectURI},
		"response_type":         {"code"},
		"scope":                 {googleScope},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"access_type":           {"offline"},
		"prompt":                {"consent"},
	}
	return doc.AuthorizationEndpoint + "?" + params.Encode(), nil
}

// ExchangeCode implements provider: it trades the authorization code for
// tokens, verifies the id_token signature and claims (including nonce), and
// enforces email_verified == true before returning a profile.
func (p *googleProvider) ExchangeCode(ctx context.Context, code, codeVerifier, nonce string) (*Tokens, *Profile, error) {
	doc, err := p.discoveryDoc(ctx)
	if err != nil {
		return nil, nil, err
	}
	values := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.redirectURI},
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
		"code_verifier": {codeVerifier},
	}
	tr, err := postForm(ctx, p.httpClient, doc.TokenEndpoint, values)
	if err != nil {
		return nil, nil, err
	}
	tokens := tr.tokensFrom(p.now(), "")

	// Verify the id_token: signature (JWKS), iss, aud, exp, and nonce.
	claims, err := verifyIDToken(ctx, tokens.IDToken, p.jwks, issuerOf(doc), p.clientID, nonce, p.now())
	if err != nil {
		return nil, nil, err
	}
	if claims.EmailVerified == nil || !*claims.EmailVerified {
		// Unverified Google accounts must fail before any user is created
		// or session cookie issued.
		return nil, nil, ErrUnverified
	}
	profile := &Profile{
		ProviderUserID: claims.Sub,
		DisplayName:    displayNameOr(claims.Name, "Google User"),
		AvatarURL:      claims.Picture,
		Verified:       true,
	}
	return tokens, profile, nil
}

// Refresh implements provider. Google returns a fresh id_token alongside
// the new access token when the grant was issued with access_type=offline.
func (p *googleProvider) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	doc, err := p.discoveryDoc(ctx)
	if err != nil {
		return nil, err
	}
	values := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
	}
	tr, err := postForm(ctx, p.httpClient, doc.TokenEndpoint, values)
	if err != nil {
		// A revoked or expired refresh token fails here; the service
		// clears the session cookies.
		return nil, err
	}
	tokens := tr.tokensFrom(p.now(), refreshToken)
	if tokens.IDToken != "" {
		// Re-validate the refreshed id_token (no nonce: the nonce binds
		// the original authorization request only).
		if _, err := verifyIDToken(ctx, tokens.IDToken, p.jwks, issuerOf(doc), p.clientID, "", p.now()); err != nil {
			return nil, err
		}
	}
	return tokens, nil
}

// Revoke implements provider: best-effort revocation at Google's token
// revocation endpoint.
func (p *googleProvider) Revoke(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		p.revokeURL+"?"+url.Values{"token": {token}}.Encode(), nil)
	if err != nil {
		return fmt.Errorf("%w: build revocation request: %v", ErrUpstream, err)
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%w: revocation status %d", ErrUpstream, resp.StatusCode)
	}
	return nil
}

// SessionValid implements provider: the id_token signature and expiry are
// checked locally against the cached JWKS; without an id_token the access
// token expiry is the only signal.
func (p *googleProvider) SessionValid(ctx context.Context, t *Tokens, now time.Time) error {
	if t.IDToken != "" {
		doc, err := p.discoveryDoc(ctx)
		if err != nil {
			return err
		}
		if _, err := verifyIDToken(ctx, t.IDToken, p.jwks, issuerOf(doc), p.clientID, "", now); err != nil {
			return err
		}
		return nil
	}
	if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
		return ErrUnauthenticated
	}
	return nil
}
