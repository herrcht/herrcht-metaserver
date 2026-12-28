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
	// googleScope requests OIDC identity plus the email_verified claim.
	// Emails themselves are never stored, returned, or logged.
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
// OIDC service, including id_token signature verification. Provider tokens
// are used only in-flight during the callback and then discarded.
type googleProvider struct {
	clientID     string
	clientSecret string
	redirectURI  string
	httpClient   *http.Client
	discoveryURL string
	now          func() time.Time

	mu          sync.Mutex
	discovery   *googleDiscovery
	discoveryAt time.Time
	jwks        *jwksCache
}

// newGoogleProvider builds a Google OIDC client. discoveryURL falls back to
// Google's production endpoint when empty.
func newGoogleProvider(clientID, clientSecret, publicBaseURL string, httpClient *http.Client, now func() time.Time, discoveryURL string) *googleProvider {
	if discoveryURL == "" {
		discoveryURL = defaultGoogleDiscoveryURL
	}
	p := &googleProvider{
		clientID:     clientID,
		clientSecret: clientSecret,
		redirectURI:  redirectURIFor(publicBaseURL, ProviderGoogle),
		httpClient:   httpClient,
		discoveryURL: discoveryURL,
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

// AuthCodeURL implements provider.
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
		"prompt":                {"consent"},
	}
	return doc.AuthorizationEndpoint + "?" + params.Encode(), nil
}

// ExchangeCode implements provider: it trades the authorization code for
// tokens, verifies the id_token signature and claims (including nonce),
// and enforces email_verified == true before returning a profile. The
// provider tokens are discarded afterwards: the internal session is
// carried exclusively by the metaserver's own credentials.
func (p *googleProvider) ExchangeCode(ctx context.Context, code, codeVerifier, nonce string) (*Profile, error) {
	doc, err := p.discoveryDoc(ctx)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	tokens := tr.tokensFrom(p.now(), "")

	// Verify the id_token: signature (JWKS), iss, aud, exp, and nonce.
	claims, err := verifyIDToken(ctx, tokens.IDToken, p.jwks, issuerOf(doc), p.clientID, nonce, p.now())
	if err != nil {
		return nil, err
	}
	if claims.EmailVerified == nil || !*claims.EmailVerified {
		// Unverified Google accounts must fail before any user is created
		// or session cookie issued.
		return nil, ErrUnverified
	}
	return &Profile{
		ProviderUserID: claims.Sub,
		DisplayName:    displayNameOr(claims.Name, "Google User"),
		Verified:       true,
	}, nil
}
