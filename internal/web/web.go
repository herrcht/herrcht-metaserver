// Package web provides a minimal server-rendered UI for the metaserver,
// used to exercise the stateless OIDC/OAuth2 authentication flow in the
// browser. It relies solely on the standard library (html/template with
// auto-escaping over an embed.FS) — no external build step.
package web

import (
	"embed"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

//go:embed templates/*.html.tmpl
var templateFS embed.FS

// Options configures the web UI.
type Options struct {
	// Auth is the auth middleware used to optionally inject the session
	// on the home page; nil means "always unauthenticated".
	Auth *auth.Middleware
	// GoogleEnabled and DiscordEnabled control whether each provider's
	// login button is offered; disabled providers render a note instead.
	GoogleEnabled  bool
	DiscordEnabled bool
}

// Server renders the web UI pages from embedded templates.
type Server struct {
	homeTemplate  *template.Template
	loginTemplate *template.Template
	opts          Options
}

// New parses the embedded templates and builds the web server. Template
// parse failures are programmer errors and panic at startup.
func New(opts Options) *Server {
	return &Server{
		homeTemplate:  template.Must(template.ParseFS(templateFS, "templates/home.html.tmpl")),
		loginTemplate: template.Must(template.ParseFS(templateFS, "templates/login.html.tmpl")),
		opts:          opts,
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
}

// homeData is the view model for the home page. Provider tokens are
// deliberately absent: only the minimal profile is rendered.
type homeData struct {
	User      *auth.Session // nil when unauthenticated
	CSRFToken string        // double-submit token mirrored from the cookie
}

// handleHome renders the home/status page.
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	data := homeData{}
	if session, ok := auth.UserFromContext(r.Context()); ok && session != nil {
		data.User = session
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
