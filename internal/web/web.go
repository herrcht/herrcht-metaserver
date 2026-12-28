// Package web provides a minimal server-rendered UI for the metaserver,
// used to exercise the internal-account authentication flow and account
// management in the browser. It relies solely on the standard library
// (html/template with auto-escaping over an embed.FS) — no external build
// step and no framework JavaScript.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

//go:embed templates/*.html.tmpl
var templateFS embed.FS

// Options configures the web UI.
type Options struct {
	// Auth is the auth middleware used to optionally inject the session
	// on the home and account pages; nil means "always unauthenticated".
	Auth *auth.Middleware
	// Service loads account profiles for the home and account pages; nil
	// disables those pages' authenticated views.
	Service *auth.Service
	// GoogleEnabled and DiscordEnabled control whether each provider's
	// login/link button is offered; disabled providers render a note
	// instead.
	GoogleEnabled  bool
	DiscordEnabled bool
}

// Server renders the web UI pages from embedded templates.
type Server struct {
	homeTemplate    *template.Template
	loginTemplate   *template.Template
	accountTemplate *template.Template
	catalogJSON     template.JS
	opts            Options
}

// New parses the embedded templates and builds the web server. Template
// parse failures are programmer errors and panic at startup.
func New(opts Options) *Server {
	catalog, err := json.Marshal(avatar.Catalog())
	if err != nil {
		// Marshaling the fixed catalog cannot realistically fail.
		panic("web: marshal avatar catalog: " + err.Error())
	}
	return &Server{
		homeTemplate:    template.Must(template.ParseFS(templateFS, "templates/home.html.tmpl")),
		loginTemplate:   template.Must(template.ParseFS(templateFS, "templates/login.html.tmpl")),
		accountTemplate: template.Must(template.ParseFS(templateFS, "templates/account.html.tmpl")),
		catalogJSON:     template.JS(catalog),
		opts:            opts,
	}
}

// Register mounts the web UI routes on the mux. The home page uses the
// exact-root pattern so the router's RFC 9457 fallback keeps handling
// unknown routes.
func (s *Server) Register(mux *http.ServeMux) {
	var homeHandler http.Handler = http.HandlerFunc(s.handleHome)
	if s.opts.Auth != nil {
		homeHandler = s.opts.Auth.OptionalUser(homeHandler)
	}
	mux.Handle("GET /{$}", homeHandler)
	mux.HandleFunc("GET /login", s.handleLogin)
	if s.opts.Auth != nil {
		mux.Handle("GET /account", s.opts.Auth.OptionalUser(http.HandlerFunc(s.handleAccount)))
	} else {
		// Without an auth service the account page always redirects to
		// the login page.
		mux.HandleFunc("GET /account", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?return_to=%2Faccount", http.StatusFound)
		})
	}
}

// homeData is the view model for the home page. Provider tokens are
// deliberately absent: only the internal profile is rendered.
type homeData struct {
	UserID      int64  // 0 when unauthenticated
	DisplayName string // empty when unauthenticated
	CSRFToken   string // double-submit token mirrored from the cookie
}

// handleHome renders the home/status page.
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	data := homeData{}
	session, ok := auth.UserFromContext(r.Context())
	if ok && session != nil && s.opts.Service != nil {
		if profile, err := s.opts.Service.Profile(r.Context(), session.UserID); err == nil {
			data.UserID = profile.UserID
			data.DisplayName = profile.DisplayName
		}
		// Inject the CSRF token so the logout button can mirror it into
		// the X-CSRF-Token header.
		if cookie, err := r.Cookie(auth.CSRFCookieName); err == nil {
			data.CSRFToken = cookie.Value
		}
	}
	s.render(w, s.homeTemplate, data)
}

// loginData is the view model for the login page.
type loginData struct {
	GoogleEnabled   bool
	DiscordEnabled  bool
	GoogleLoginURL  string
	DiscordLoginURL string
	ErrorMessage    string
}

// handleLogin renders the login page, preserving the validated return_to
// path in the provider login URLs and mapping known error codes to fixed,
// user-friendly messages. The raw error query value is never rendered.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	returnTo, err := domain.ValidateReturnTo(r.URL.Query().Get("return_to"))
	if err != nil {
		// The page is lenient; the login endpoints remain strict.
		returnTo = "/"
	}
	data := loginData{
		GoogleEnabled:  s.opts.GoogleEnabled,
		DiscordEnabled: s.opts.DiscordEnabled,
		ErrorMessage:   loginErrorMessage(r.URL.Query().Get("error")),
	}
	if data.GoogleEnabled {
		data.GoogleLoginURL = providerLoginURL(domain.ProviderGoogle, returnTo)
	}
	if data.DiscordEnabled {
		data.DiscordLoginURL = providerLoginURL(domain.ProviderDiscord, returnTo)
	}
	s.render(w, s.loginTemplate, data)
}

// accountData is the view model for the account page.
type accountData struct {
	UserID         int64
	DisplayName    string
	AvatarConfig   avatar.Config
	CatalogJSON    template.JS
	CurrentAvatar  template.JS
	CSRFToken      string
	GoogleEnabled  bool
	DiscordEnabled bool
	GoogleLinked   bool
	DiscordLinked  bool
	CanUnlink      bool
	Message        string
	MessageKind    string // "error" or "success"; empty renders no banner
}

// handleAccount renders the account management page. Unauthenticated
// visitors are redirected to the login page with return_to=/account.
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	session, ok := auth.UserFromContext(r.Context())
	if !ok || session == nil || s.opts.Service == nil {
		http.Redirect(w, r, "/login?return_to=%2Faccount", http.StatusFound)
		return
	}
	profile, err := s.opts.Service.Profile(r.Context(), session.UserID)
	if err != nil {
		if errors.Is(err, auth.ErrUserNotFound) {
			http.Redirect(w, r, "/login?error=session_expired", http.StatusFound)
			return
		}
		slog.Error("web_account_profile_failed", "error", err)
		http.Redirect(w, r, "/login?error=session_expired", http.StatusFound)
		return
	}

	data := accountData{
		UserID:         profile.UserID,
		DisplayName:    profile.DisplayName,
		AvatarConfig:   profile.AvatarConfig,
		CatalogJSON:    s.catalogJSON,
		CSRFToken:      csrfTokenFromRequest(r),
		GoogleEnabled:  s.opts.GoogleEnabled,
		DiscordEnabled: s.opts.DiscordEnabled,
		CanUnlink:      len(profile.LinkedProviders) > 1,
	}
	linked := make(map[string]bool, len(profile.LinkedProviders))
	for _, provider := range profile.LinkedProviders {
		linked[provider] = true
	}
	data.GoogleLinked = linked[domain.ProviderGoogle]
	data.DiscordLinked = linked[domain.ProviderDiscord]

	currentAvatar, err := json.Marshal(profile.AvatarConfig)
	if err != nil {
		// Marshaling a validated catalog config cannot realistically fail.
		currentAvatar = []byte("{}")
	}
	data.CurrentAvatar = template.JS(currentAvatar)

	data.Message, data.MessageKind = accountMessage(r.URL.Query())
	s.render(w, s.accountTemplate, data)
}

// accountMessage maps the account page query parameters (?error=,
// ?linked=, ?welcome=) to fixed, user-friendly banners. Raw query values
// are never reflected into the page.
func accountMessage(query url.Values) (message, kind string) {
	switch code := query.Get("error"); code {
	case "":
	case "identity_already_linked":
		return "That external account is already linked to another account.", "error"
	case "provider_already_linked":
		return "Your account already links that provider. Unlink it first to connect a different account.", "error"
	case "unverified_account":
		return "That account is not verified with the provider. Verify it there, then try again.", "error"
	case "access_denied":
		return "The request was cancelled. You can try again at any time.", "error"
	case "session_expired":
		return "Your session has ended. Please sign in again.", "error"
	default:
		return "The request failed. Please try again.", "error"
	}
	switch provider := query.Get("linked"); provider {
	case domain.ProviderGoogle:
		return "Google account linked successfully.", "success"
	case domain.ProviderDiscord:
		return "Discord account linked successfully.", "success"
	case "":
	default:
		return "The action completed, but the provider name was not recognized.", "error"
	}
	if query.Get("welcome") != "" {
		return "Welcome to the Herrcht catalog! Set your display name and avatar below.", "success"
	}
	return "", ""
}

// csrfTokenFromRequest mirrors the double-submit CSRF cookie into the view
// model so pages can send it in the X-CSRF-Token header.
func csrfTokenFromRequest(r *http.Request) string {
	if cookie, err := r.Cookie(auth.CSRFCookieName); err == nil {
		return cookie.Value
	}
	return ""
}

// providerLoginURL builds the API login URL with the URL-encoded return
// path so nested query parameters survive the round-trip.
func providerLoginURL(provider, returnTo string) string {
	return "/api/v1/auth/" + provider + "/login?return_to=" + url.QueryEscape(returnTo)
}

// loginErrorMessage maps known error codes to fixed messages. Unknown
// codes receive a generic message; the query value itself is never
// reflected into the page.
func loginErrorMessage(code string) string {
	switch code {
	case "":
		return ""
	case "unverified_account":
		return "That account is not verified with the sign-in provider. Please verify your account with the provider, then try again."
	case "invalid_state":
		return "The sign-in request expired or was invalid. Please try again."
	case "access_denied":
		return "Sign-in was cancelled. You can try again at any time."
	case "session_expired":
		return "Your session has ended. Please sign in again."
	default:
		return "Sign-in failed. Please try again."
	}
}

// render executes a template as an HTML response.
func (s *Server) render(w http.ResponseWriter, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		// The response may already be partially written; log and stop.
		slog.Error("web_template_render_failed", "error", err)
	}
}
