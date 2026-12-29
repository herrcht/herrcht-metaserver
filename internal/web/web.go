// Package web provides a minimal server-rendered UI for the metaserver,
// used to exercise the internal-account authentication flow and account
// management in the browser. It relies solely on the standard library
// (html/template with auto-escaping over an embed.FS) — no external build
// step and no framework JavaScript. The UI is localized (internal/i18n)
// and themed (light/dark/system) with preferences resolved per request
// from the database (authenticated), the preference cookies or query
// parameter, the Accept-Language header, and finally sane defaults.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
	"github.com/herrcht/herrcht-metaserver/internal/i18n"
)

//go:embed templates/*.html.tmpl
var templateFS embed.FS

//go:embed static/style.css static/app.js static/admin.js
var staticFS embed.FS

// Options configures the web UI.
type Options struct {
	// Auth is the auth middleware used to optionally inject the session
	// on the home, login, and account pages; nil means "always
	// unauthenticated".
	Auth *auth.Middleware
	// Service loads account profiles (and database preferences) for the
	// authenticated pages; nil disables those views.
	Service *auth.Service
	// GoogleEnabled and DiscordEnabled control whether each provider's
	// login/link button is offered; disabled providers render a note
	// instead.
	GoogleEnabled  bool
	DiscordEnabled bool
	// CookieSecure mirrors the auth cookie Secure flag so preference
	// cookies written by the UI carry the same posture.
	CookieSecure bool
}

// Server renders the web UI pages from embedded templates.
type Server struct {
	homeTemplate        *template.Template
	loginTemplate       *template.Template
	accountTemplate     *template.Template
	preferencesTemplate *template.Template
	adminTemplate       *template.Template
	forbiddenTemplate   *template.Template
	styleCSS            []byte
	appJS               []byte
	adminJS             []byte
	opts                Options
}

// New parses the embedded templates and builds the web server. Template
// parse failures are programmer errors and panic at startup.
func New(opts Options) *Server {
	styleCSS, err := fs.ReadFile(staticFS, "static/style.css")
	if err != nil {
		panic("web: read embedded style.css: " + err.Error())
	}
	appJS, err := fs.ReadFile(staticFS, "static/app.js")
	if err != nil {
		panic("web: read embedded app.js: " + err.Error())
	}
	adminJS, err := fs.ReadFile(staticFS, "static/admin.js")
	if err != nil {
		panic("web: read embedded admin.js: " + err.Error())
	}
	return &Server{
		homeTemplate:        parsePage("home.html.tmpl"),
		loginTemplate:       parsePage("login.html.tmpl"),
		accountTemplate:     parsePage("account.html.tmpl"),
		preferencesTemplate: parsePage("preferences.html.tmpl"),
		adminTemplate:       parsePage("admin.html.tmpl"),
		forbiddenTemplate:   template.Must(template.New("forbidden").Parse(forbiddenHTML)),
		styleCSS:            styleCSS,
		appJS:               appJS,
		adminJS:             adminJS,
		opts:                opts,
	}
}

// forbiddenHTML is the minimal localized 403 page template.
const forbiddenHTML = `<!DOCTYPE html>
<html lang="{{.Lang}}" data-theme="{{.Theme}}">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>403</title>
	<link rel="stylesheet" href="/static/style.css">
</head>
<body>
	<main class="card">
		<h1>403</h1>
		<p>{{.Bundle.T "admin.forbidden"}}</p>
		<p><a href="/">{{.Bundle.T "common.back_home"}}</a></p>
	</main>
</body>
</html>`

// parsePage parses a page template together with the shared header
// partial and returns the page template for execution. ParseFS returns
// the FIRST file of the set, so the page must be looked up by name
// (html/template names templates by their file base name).
func parsePage(page string) *template.Template {
	set := template.Must(template.ParseFS(templateFS, "templates/header.html.tmpl", "templates/"+page))
	tmpl := set.Lookup(page)
	if tmpl == nil {
		panic("web: template not found: " + page)
	}
	return tmpl
}

// Register mounts the web UI routes on the mux. The home page uses the
// exact-root pattern so the router's RFC 9457 fallback keeps handling
// unknown routes.
func (s *Server) Register(mux *http.ServeMux) {
	// Static assets (shared stylesheet + behavior).
	mux.HandleFunc("GET /static/style.css", s.handleStyleCSS)
	mux.HandleFunc("GET /static/app.js", s.handleAppJS)
	mux.HandleFunc("GET /static/admin.js", s.handleAdminJS)

	// Pages. The login page optionally carries a session so an
	// authenticated visitor sees their database preferences too.
	var loginHandler http.Handler = http.HandlerFunc(s.handleLogin)
	var homeHandler http.Handler = http.HandlerFunc(s.handleHome)
	var accountHandler http.Handler = http.HandlerFunc(s.handleAccount)
	var preferencesHandler http.Handler = http.HandlerFunc(s.handlePreferences)
	var adminHandler http.Handler = http.HandlerFunc(s.handleAdminRBAC)
	if s.opts.Auth != nil {
		loginHandler = s.opts.Auth.OptionalUser(loginHandler)
		homeHandler = s.opts.Auth.OptionalUser(homeHandler)
		accountHandler = s.opts.Auth.OptionalUser(accountHandler)
		preferencesHandler = s.opts.Auth.OptionalUser(preferencesHandler)
		adminHandler = s.opts.Auth.OptionalUser(adminHandler)
	}
	mux.Handle("GET /{$}", homeHandler)
	mux.Handle("GET /login", loginHandler)
	mux.Handle("GET /account", accountHandler)
	mux.Handle("GET /preferences", preferencesHandler)
	mux.Handle("GET /admin/rbac", adminHandler)
}

// pageData is embedded in every page view model. Bundle carries the
// resolved translation bundle; Lang/Theme drive the <html> attributes.
type pageData struct {
	Bundle         *i18n.Bundle
	Lang           string
	Theme          string
	Authed         bool
	AuthedJS       template.JS
	AdminAccess    bool
	UserID         string
	DisplayName    string
	CSRFToken      string
	Languages      []i18n.Language
	GoogleEnabled  bool
	DiscordEnabled bool
}

// homeData is the view model for the home page.
type homeData struct {
	pageData
}

// handleHome renders the home/status page.
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	profile := s.profileFor(r)
	data, cookies := s.baseData(r, profile)
	s.applyCookies(w, cookies)
	s.render(w, r, s.homeTemplate, homeData{pageData: data})
}

// loginData is the view model for the login page.
type loginData struct {
	pageData
	GoogleLoginURL  string
	DiscordLoginURL string
	ErrorMessage    string
}

// handleLogin renders the login page, preserving the validated return_to
// path in the provider login URLs and mapping known error codes to fixed,
// translated messages. The raw error query value is never rendered.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	profile := s.profileFor(r)
	data, cookies := s.baseData(r, profile)
	page := loginData{pageData: data}

	returnTo, err := domain.ValidateReturnTo(r.URL.Query().Get("return_to"))
	if err != nil {
		// The page is lenient; the login endpoints remain strict.
		returnTo = "/"
	}
	if s.opts.GoogleEnabled {
		page.GoogleLoginURL = providerLoginURL(domain.ProviderGoogle, returnTo)
	}
	if s.opts.DiscordEnabled {
		page.DiscordLoginURL = providerLoginURL(domain.ProviderDiscord, returnTo)
	}
	page.ErrorMessage = loginErrorMessage(data.Bundle, r.URL.Query().Get("error"))
	s.applyCookies(w, cookies)
	s.render(w, r, s.loginTemplate, page)
}

// accountData is the view model for the account page.
type accountData struct {
	pageData
	AccountID     string
	DisplayName   string
	RoleBadge     string
	RoleClass     string
	CatalogJSON   template.JS
	CurrentAvatar template.JS
	I18nJS        template.JS
	GoogleLinked  bool
	DiscordLinked bool
	CanUnlink     bool
	Message       string
	MessageKind   string // "error" or "success"; empty renders no banner
}

// localizedCatalog returns the avatar part catalog with category and part
// labels translated for the active language bundle. IDs and palette colors
// remain server constants.
func localizedCatalog(bundle *i18n.Bundle) []avatar.Category {
	catalog := avatar.Catalog()
	for i := range catalog {
		category := &catalog[i]
		category.Label = bundle.T("avatar.category." + category.Key)
		for j := range category.Parts {
			part := &category.Parts[j]
			part.Label = bundle.T("avatar.part." + category.Key + "." + part.ID)
		}
	}
	return catalog
}

// handleAccount renders the account management page. Unauthenticated
// visitors are redirected to the login page with return_to=/account.
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	profile := s.profileFor(r)
	if profile == nil {
		http.Redirect(w, r, "/login?return_to=%2Faccount", http.StatusFound)
		return
	}
	data, cookies := s.baseData(r, profile)
	roleBadge := data.Bundle.T("account.role_user")
	roleClass := "badge"
	for _, role := range profile.Roles {
		if role == auth.RoleAdminCode {
			roleBadge = data.Bundle.T("account.role_admin")
			roleClass = "badge badge-admin"
			break
		}
	}
	catalogJSON, err := json.Marshal(localizedCatalog(data.Bundle))
	if err != nil {
		// Marshaling the fixed catalog cannot realistically fail.
		panic("web: marshal avatar catalog: " + err.Error())
	}
	page := accountData{
		pageData:    data,
		AccountID:   profile.UserID,
		DisplayName: profile.DisplayName,
		RoleBadge:   roleBadge,
		RoleClass:   roleClass,
		CatalogJSON: template.JS(catalogJSON),
		CanUnlink:   len(profile.LinkedProviders) > 1,
	}
	linked := make(map[string]bool, len(profile.LinkedProviders))
	for _, provider := range profile.LinkedProviders {
		linked[provider] = true
	}
	page.GoogleLinked = linked[domain.ProviderGoogle]
	page.DiscordLinked = linked[domain.ProviderDiscord]

	currentAvatar, err := json.Marshal(profile.AvatarConfig)
	if err != nil {
		// Marshaling a validated catalog config cannot realistically fail.
		currentAvatar = []byte("{}")
	}
	page.CurrentAvatar = template.JS(currentAvatar)
	page.I18nJS = template.JS(mustJSON(map[string]string{
		"saved":           data.Bundle.T("account.saved"),
		"save_error":      data.Bundle.T("account.save_error"),
		"network_error":   data.Bundle.T("account.network_error"),
		"unlink_keep_one": data.Bundle.T("account.unlink_keep_one"),
		"unlink_error":    data.Bundle.T("account.unlink_error"),
		"delete_confirm":  data.Bundle.T("account.delete_confirm"),
		"copied":          data.Bundle.T("account.copied"),
	}))
	page.Message, page.MessageKind = accountMessage(data.Bundle, r.URL.Query())
	s.applyCookies(w, cookies)
	s.render(w, r, s.accountTemplate, page)
}

// preferencesData is the view model for the /preferences page.
type preferencesData struct {
	pageData
}

// handlePreferences renders the standalone preferences page. It is
// available both anonymously and while signed in, so theme and language
// controls never live inside the account profile.
func (s *Server) handlePreferences(w http.ResponseWriter, r *http.Request) {
	profile := s.profileFor(r)
	data, cookies := s.baseData(r, profile)
	s.applyCookies(w, cookies)
	s.render(w, r, s.preferencesTemplate, preferencesData{pageData: data})
}

// adminData is the view model for the /admin/rbac page.
type adminData struct {
	pageData
	RBACJSON template.JS
}

// handleAdminRBAC renders the admin RBAC page. Unauthenticated visitors
// are redirected to the login page; authenticated visitors without any
// admin permission receive a localized 403.
func (s *Server) handleAdminRBAC(w http.ResponseWriter, r *http.Request) {
	profile := s.profileFor(r)
	if profile == nil {
		http.Redirect(w, r, "/login?return_to=%2Fadmin%2Frbac", http.StatusFound)
		return
	}
	data, cookies := s.baseData(r, profile)
	if !data.AdminAccess {
		s.applyCookies(w, cookies)
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, s.forbiddenTemplate, adminData{pageData: data, RBACJSON: template.JS("{}")})
		return
	}

	permissions, err := s.opts.Service.ListPermissions(r.Context())
	if err != nil {
		slog.Error("web_admin_permissions_failed", "error", err)
		http.Redirect(w, r, "/?error=admin", http.StatusFound)
		return
	}
	roles, err := s.opts.Service.ListRoles(r.Context())
	if err != nil {
		slog.Error("web_admin_roles_failed", "error", err)
		http.Redirect(w, r, "/?error=admin", http.StatusFound)
		return
	}
	rbacJSON, err := json.Marshal(map[string]any{
		"permissions": permissions,
		"roles":       roles,
		"i18n": map[string]string{
			"system":              data.Bundle.T("admin.system"),
			"immutable":           data.Bundle.T("admin.immutable"),
			"permissions":         data.Bundle.T("admin.permissions"),
			"user_count":          data.Bundle.T("admin.user_count"),
			"edit":                data.Bundle.T("admin.edit"),
			"delete":              data.Bundle.T("admin.delete"),
			"new_role":            data.Bundle.T("admin.new_role"),
			"role_saved":          data.Bundle.T("admin.role_saved"),
			"role_deleted":        data.Bundle.T("admin.role_deleted"),
			"roles_updated":       data.Bundle.T("admin.roles_updated"),
			"admin_error":         data.Bundle.T("admin.admin_error"),
			"keep_last_admin":     data.Bundle.T("admin.keep_last_admin"),
			"cannot_edit_admin":   data.Bundle.T("admin.cannot_edit_admin"),
			"current_roles":       data.Bundle.T("admin.current_roles"),
			"assign_roles":        data.Bundle.T("admin.assign_roles"),
			"save_roles":          data.Bundle.T("admin.save_roles"),
			"no_results":          data.Bundle.T("admin.no_results"),
			"confirm_delete_role": data.Bundle.T("admin.confirm_delete_role"),
		},
	})
	if err != nil {
		// Marshaling the fixed RBAC payload cannot realistically fail.
		panic("web: marshal RBAC payload: " + err.Error())
	}

	page := adminData{pageData: data, RBACJSON: template.JS(rbacJSON)}
	s.applyCookies(w, cookies)
	s.render(w, r, s.adminTemplate, page)
}

// hasAdminAccess reports whether the user holds any of the admin
// permissions that unlock the /admin/rbac navigation entry.
func (s *Server) hasAdminAccess(r *http.Request, userID string) bool {
	if s.opts.Service == nil {
		return false
	}
	permissions, err := s.opts.Service.EffectivePermissions(r.Context(), userID)
	if err != nil {
		return false
	}
	for _, permission := range permissions {
		switch permission {
		case auth.PermRoleView, auth.PermUserView, auth.PermUserSearch:
			return true
		}
	}
	return false
}

// handleAdminJS serves the admin page behavior.
func (s *Server) handleAdminJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.adminJS)
}

// profileFor loads the authenticated account profile for a request, or
// nil when the request is anonymous or the profile cannot be loaded.
func (s *Server) profileFor(r *http.Request) *auth.ProfileView {
	session, ok := auth.UserFromContext(r.Context())
	if !ok || session == nil || s.opts.Service == nil {
		return nil
	}
	profile, err := s.opts.Service.Profile(r.Context(), session.UserID)
	if err != nil {
		if !errors.Is(err, auth.ErrUserNotFound) {
			slog.Error("web_profile_load_failed", "error", err)
		}
		return nil
	}
	return profile
}

// baseData builds the shared view model for a request. When a profile is
// present (authenticated), its database preferences take precedence;
// otherwise the resolution order is the ?lang query parameter, the
// preference cookies, the Accept-Language header, and the defaults. It
// also returns any cookies to set (e.g. a ?lang= override persisted for
// subsequent SSR renders).
func (s *Server) baseData(r *http.Request, profile *auth.ProfileView) (pageData, []*http.Cookie) {
	data := pageData{
		Languages:      i18n.Available(),
		GoogleEnabled:  s.opts.GoogleEnabled,
		DiscordEnabled: s.opts.DiscordEnabled,
		AuthedJS:       "false",
	}

	theme := domain.ThemeSystem
	lang := i18n.DefaultLanguage
	var cookies []*http.Cookie

	if profile != nil {
		// Database preferences win for authenticated users.
		if domain.ValidateThemePreference(profile.ThemePreference) == nil {
			theme = profile.ThemePreference
		}
		if i18n.Exists(profile.Language) {
			lang = profile.Language
		}
		data.Authed = true
		data.AuthedJS = "true"
		data.UserID = profile.UserID
		data.DisplayName = profile.DisplayName
		data.AdminAccess = s.hasAdminAccess(r, profile.UserID)
		if cookie, err := r.Cookie(auth.CSRFCookieName); err == nil {
			data.CSRFToken = cookie.Value
		}
	} else {
		lang = i18n.Resolve("", cookieValue(r, i18n.CookieName), r.Header.Get("Accept-Language"))
		// An explicit ?lang= query parameter overrides the cookie and is
		// persisted so the next SSR render matches without the query.
		if query := r.URL.Query().Get("lang"); query != "" {
			if code := i18n.Normalize(query); code != "" {
				lang = code
				cookies = append(cookies, i18n.SetPreferenceCookie(i18n.CookieName, code, s.opts.CookieSecure))
			}
		}
		if value := cookieValue(r, i18n.ThemeCookieName); value != "" {
			if sanitized := i18n.CookieValue("theme", value); sanitized != "" {
				theme = sanitized
			}
		}
	}

	data.Theme = theme
	data.Lang = lang
	data.Bundle = i18n.New(lang)
	return data, cookies
}

// cookieValue reads and validates a preference cookie.
func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// applyCookies writes response cookies (preference overrides).
func (s *Server) applyCookies(w http.ResponseWriter, cookies []*http.Cookie) {
	for _, cookie := range cookies {
		http.SetCookie(w, cookie)
	}
}

// handleStyleCSS serves the shared stylesheet.
func (s *Server) handleStyleCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.styleCSS)
}

// handleAppJS serves the shared front-end behavior.
func (s *Server) handleAppJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.appJS)
}

// accountMessage maps the account page query parameters (?error=,
// ?linked=, ?welcome=) to fixed, translated banners. Raw query values
// are never reflected into the page.
func accountMessage(b *i18n.Bundle, query url.Values) (message, kind string) {
	switch code := query.Get("error"); code {
	case "":
	case "identity_already_linked":
		return b.T("account.message.identity_already_linked"), "error"
	case "provider_already_linked":
		return b.T("account.message.provider_already_linked"), "error"
	case "unverified_account":
		return b.T("account.message.unverified_account"), "error"
	case "access_denied":
		return b.T("account.message.access_denied"), "error"
	case "session_expired":
		return b.T("account.message.session_expired"), "error"
	default:
		return b.T("account.message.generic"), "error"
	}
	switch provider := query.Get("linked"); provider {
	case domain.ProviderGoogle:
		return b.T("account.message.linked_google"), "success"
	case domain.ProviderDiscord:
		return b.T("account.message.linked_discord"), "success"
	case "":
	default:
		return b.T("account.message.linked_unknown"), "error"
	}
	if query.Get("welcome") != "" {
		return b.T("account.message.welcome"), "success"
	}
	return "", ""
}

// providerLoginURL builds the API login URL with the URL-encoded return
// path so nested query parameters survive the round-trip.
func providerLoginURL(provider, returnTo string) string {
	return "/api/v1/auth/" + provider + "/login?return_to=" + url.QueryEscape(returnTo)
}

// loginErrorMessage maps known error codes to fixed translated messages.
// Unknown codes receive the generic message; the query value itself is
// never reflected into the page.
func loginErrorMessage(b *i18n.Bundle, code string) string {
	switch code {
	case "":
		return ""
	case "unverified_account":
		return b.T("login.error.unverified_account")
	case "invalid_state":
		return b.T("login.error.invalid_state")
	case "access_denied":
		return b.T("login.error.access_denied")
	case "session_expired":
		return b.T("login.error.session_expired")
	default:
		return b.T("login.error.generic")
	}
}

// mustJSON marshals v for embedding into a <script> block. The inputs
// are fixed server-side maps, so failures are programmer errors.
func mustJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic("web: marshal embedded JSON: " + err.Error())
	}
	return data
}

// render executes a template as an HTML response.
func (s *Server) render(w http.ResponseWriter, _ *http.Request, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		// The response may already be partially written; log and stop.
		slog.Error("web_template_render_failed", "error", err)
	}
}
