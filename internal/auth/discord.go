package auth

import (
	"context"
	"net/http"
	"net/url"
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
	// Verified is required to be true; a missing value fails the check.
	Verified *bool `json:"verified"`
}

// discordProvider implements the OAuth2 Authorization Code Flow against
// Discord, including the verified-account check. Provider tokens are used
// only in-flight during the callback and then discarded.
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
// The provider tokens are discarded afterwards: the internal session is
// carried exclusively by the metaserver's own credentials.
func (p *discordProvider) ExchangeCode(ctx context.Context, code, codeVerifier, _ string) (*Profile, error) {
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
		return nil, err
	}
	tokens := tr.tokensFrom(p.now(), "")

	var user discordUser
	if err := getJSON(ctx, p.httpClient, p.apiBase+"/users/@me", tokens.AccessToken, &user); err != nil {
		return nil, err
	}
	if user.Verified == nil || !*user.Verified {
		// Unverified Discord accounts must fail before any user is created
		// or session cookie issued.
		return nil, ErrUnverified
	}
	return &Profile{
		ProviderUserID: user.ID,
		DisplayName:    displayNameOr(user.GlobalName, user.Username),
		Verified:       true,
	}, nil
}
