package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Default Discord API base (overridable for tests).
const defaultDiscordAPIBase = "https://discord.com/api/v10"

// discordScope requests the identity scope together with email: Discord
// only populates the `verified` boolean in GET /users/@me when the
// `email` scope is granted alongside `identify`. The email address
// itself is never stored, returned, or logged.
const discordScope = "identify email"

// discordUser is the subset of the Discord user object (GET /users/@me)
// required by the login flow.
type discordUser struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	GlobalName string `json:"global_name"`
	Avatar     string `json:"avatar"`
	// Verified is required to be true; a missing value fails the check.
	Verified *bool `json:"verified"`
}

// discordProvider implements the OAuth2 Authorization Code Flow against
// Discord, including the verified-account check and token refresh.
type discordProvider struct {
	clientID     string
	clientSecret string
	redirectURI  string
	httpClient   *http.Client
	apiBase      string
	now          func() time.Time
}

// newDiscordProvider builds a Discord OAuth2 client. apiBase falls back to
// the Discord v10 API when empty.
func newDiscordProvider(clientID, clientSecret, publicBaseURL string, httpClient *http.Client, now func() time.Time, apiBase string) *discordProvider {
	if apiBase == "" {
		apiBase = defaultDiscordAPIBase
	}
	return &discordProvider{
		clientID:     clientID,
		clientSecret: clientSecret,
		redirectURI:  redirectURIFor(publicBaseURL, ProviderDiscord),
		httpClient:   httpClient,
		apiBase:      apiBase,
		now:          now,
	}
}

// Name implements provider.
func (p *discordProvider) Name() string { return ProviderDiscord }

// AuthCodeURL implements provider.
func (p *discordProvider) AuthCodeURL(state, _, codeChallenge string) (string, error) {
	params := url.Values{
		"client_id":             {p.clientID},
		"redirect_uri":          {p.redirectURI},
		"response_type":         {"code"},
		"scope":                 {discordScope},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
		"prompt":                {"consent"},
	}
	return p.apiBase + "/oauth2/authorize?" + params.Encode(), nil
}

// ExchangeCode implements provider: it trades the authorization code for
// tokens, fetches the user profile from GET /users/@me, and enforces
// verified == true (a missing value also fails) before returning a profile.
func (p *discordProvider) ExchangeCode(ctx context.Context, code, codeVerifier, _ string) (*Tokens, *Profile, error) {
	values := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.redirectURI},
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
		"code_verifier": {codeVerifier},
	}
	tr, err := postForm(ctx, p.httpClient, p.apiBase+"/oauth2/token", values)
	if err != nil {
		return nil, nil, err
	}
	tokens := tr.tokensFrom(p.now(), "")

	var user discordUser
	if err := getJSON(ctx, p.httpClient, p.apiBase+"/users/@me", tokens.AccessToken, &user); err != nil {
		return nil, nil, err
	}
	if user.Verified == nil || !*user.Verified {
		// Unverified Discord accounts must fail before any user is created
		// or session cookie issued.
		return nil, nil, ErrUnverified
	}
	profile := &Profile{
		ProviderUserID: user.ID,
		DisplayName:    displayNameOr(user.GlobalName, user.Username),
		AvatarURL:      discordAvatarURL(user.ID, user.Avatar),
		Verified:       true,
	}
	return tokens, profile, nil
}

// discordAvatarURL builds the Discord CDN URL for a user avatar. An empty
// avatar hash yields an empty string (the profile then stores NULL).
func discordAvatarURL(userID, avatarHash string) string {
	if userID == "" || avatarHash == "" {
		return ""
	}
	return fmt.Sprintf("https://cdn.discordapp.com/avatars/%s/%s.png", userID, avatarHash)
}

// Refresh implements provider. Discord reissues both access and refresh
// tokens; when no new refresh token is returned, the previous one is kept.
func (p *discordProvider) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	values := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
	}
	tr, err := postForm(ctx, p.httpClient, p.apiBase+"/oauth2/token", values)
	if err != nil {
		// A revoked or expired refresh token fails here; the service
		// clears the session cookies.
		return nil, err
	}
	return tr.tokensFrom(p.now(), refreshToken), nil
}

// Revoke implements provider: best-effort revocation at Discord's token
// revocation endpoint.
func (p *discordProvider) Revoke(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	values := url.Values{
		"token":           {token},
		"token_type_hint": {"access_token"},
		"client_id":       {p.clientID},
		"client_secret":   {p.clientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		p.apiBase+"/oauth2/token/revoke",
		strings.NewReader(values.Encode()))
	if err != nil {
		return fmt.Errorf("%w: build revocation request: %v", ErrUpstream, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

// SessionValid implements provider: Discord tokens are validated purely by
// their reported expiry; an absent expiry is treated as long-lived and the
// proactive refresh interval takes over.
func (p *discordProvider) SessionValid(_ context.Context, t *Tokens, now time.Time) error {
	if !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt) {
		return ErrUnauthenticated
	}
	return nil
}
