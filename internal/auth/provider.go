package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// Supported provider names (mirroring the domain constants).
const (
	ProviderGoogle  = domain.ProviderGoogle
	ProviderDiscord = domain.ProviderDiscord
)

// Sentinel errors of the authentication flow.
var (
	// ErrUnverified marks a provider account that failed the verified
	// check (Google `email_verified` / Discord `verified`).
	ErrUnverified = errors.New("auth: account not verified")
	// ErrInvalidState indicates a missing, mismatched, or expired OAuth
	// transaction (state, PKCE verifier, or transaction cookie).
	ErrInvalidState = errors.New("auth: invalid OAuth state")
	// ErrUnauthenticated indicates no valid session could be established
	// from the request (missing, expired, or revoked credentials).
	ErrUnauthenticated = errors.New("auth: unauthenticated")
	// ErrUnknownProvider is returned for providers other than google or
	// discord, or for providers without configured credentials.
	ErrUnknownProvider = errors.New("auth: unknown or unconfigured provider")
	// ErrUpstream indicates the identity provider could not be reached or
	// returned an error. Raw tokens are never included in these errors.
	ErrUpstream = errors.New("auth: provider request failed")
	// ErrInternal indicates a local failure (cookie sealing, user
	// persistence) unrelated to the provider or the request.
	ErrInternal = errors.New("auth: internal error")
)

// Tokens holds the provider token set received during code exchange or
// refresh. Tokens are stored only in encrypted cookies, never in the
// database, and are never logged.
type Tokens struct {
	AccessToken  string
	IDToken      string // Google only
	RefreshToken string
	ExpiresAt    time.Time // zero when the provider reports no expiry
}

// Profile is the minimal verified identity extracted from a provider
// response during the callback. Emails are deliberately not part of it.
type Profile struct {
	ProviderUserID string
	DisplayName    string
	AvatarURL      string
	Verified       bool
}

// provider is the contract every identity provider implements.
type provider interface {
	// Name returns "google" or "discord".
	Name() string
	// AuthCodeURL builds the provider authorization redirect.
	AuthCodeURL(state, nonce, codeChallenge string) (string, error)
	// ExchangeCode trades an authorization code (with its PKCE verifier
	// and, for Google, the expected nonce) for tokens and the verified
	// profile. It must fail with ErrUnverified before any token or profile
	// is returned for unverified accounts.
	ExchangeCode(ctx context.Context, code, codeVerifier, nonce string) (*Tokens, *Profile, error)
	// Refresh exchanges a refresh token for a fresh token set. A revoked
	// or expired refresh token yields an error wrapping ErrUpstream.
	Refresh(ctx context.Context, refreshToken string) (*Tokens, error)
	// Revoke best-effort revokes a token at the provider.
	Revoke(ctx context.Context, token string) error
	// SessionValid reports whether the token set is still locally
	// acceptable (signature/expiry checks); an error means "refresh now".
	SessionValid(ctx context.Context, t *Tokens, now time.Time) error
}

// tokenResponse is the shared OAuth2 token endpoint response shape.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

// tokensFrom maps a token endpoint response onto Tokens, anchored at now.
func (t tokenResponse) tokensFrom(now time.Time, fallbackRefresh string) *Tokens {
	tokens := &Tokens{
		AccessToken:  t.AccessToken,
		IDToken:      t.IDToken,
		RefreshToken: t.RefreshToken,
	}
	if tokens.RefreshToken == "" {
		tokens.RefreshToken = fallbackRefresh
	}
	if t.ExpiresIn > 0 {
		tokens.ExpiresAt = now.Add(time.Duration(t.ExpiresIn) * time.Second)
	}
	return tokens
}

// postForm posts an URL-encoded form and decodes a JSON token response.
// Error messages carry the status code and error field only — never tokens.
func postForm(ctx context.Context, client *http.Client, endpoint string, values url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(values.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", ErrUpstream, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %v", ErrUpstream, err)
	}
	if resp.StatusCode != http.StatusOK {
		var errResp struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &errResp)
		if errResp.Error != "" {
			return nil, fmt.Errorf("%w: status %d: %s", ErrUpstream, resp.StatusCode, errResp.Error)
		}
		return nil, fmt.Errorf("%w: status %d", ErrUpstream, resp.StatusCode)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("%w: decode token response: %v", ErrUpstream, err)
	}
	if tr.AccessToken == "" {
		return nil, fmt.Errorf("%w: token response missing access_token", ErrUpstream)
	}
	return &tr, nil
}

// getJSON performs an authenticated GET and decodes a JSON response.
func getJSON(ctx context.Context, client *http.Client, endpoint, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("%w: build request: %v", ErrUpstream, err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: read response: %v", ErrUpstream, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrUpstream, resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: decode response: %v", ErrUpstream, err)
	}
	return nil
}

// redirectURIFor builds the absolute callback URL registered with the
// provider for a given base URL and provider name.
func redirectURIFor(publicBaseURL, providerName string) string {
	return strings.TrimRight(publicBaseURL, "/") + "/api/v1/auth/" + providerName + "/callback"
}

// decodeJSONLimit reads a size-bounded response body and decodes JSON into
// out.
func decodeJSONLimit(resp *http.Response, out any) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: read response: %v", ErrUpstream, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: decode response: %v", ErrUpstream, err)
	}
	return nil
}

// displayNameOr returns the trimmed display name, or a fallback when empty.
func displayNameOr(name, fallback string) string {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return trimmed
	}
	return fallback
}
