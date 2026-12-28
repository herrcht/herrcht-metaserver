package http

import (
	"log/slog"
	"net/http"
	"net/url"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/config"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
	"github.com/herrcht/herrcht-metaserver/internal/web"
)

// NewRouter builds the metaserver HTTP handler with the full middleware
// chain (request ID, structured logging, panic recovery, security headers,
// strict CORS) and all currently implemented routes. The auth service may
// be nil when no OIDC provider is configured; auth routes then answer 501
// and the web UI renders disabled provider buttons.
func NewRouter(cfg config.Config, logger *slog.Logger, pinger Pinger, authSvc *auth.Service) http.Handler {
	mux := http.NewServeMux()

	// Liveness and readiness probes (container orchestration).
	mux.HandleFunc("GET /healthz", healthzHandler)
	mux.HandleFunc("GET /readyz", readyzHandler(pinger))

	// Internal-account authentication API: OIDC callbacks (login and link
	// intents), the internal JWT + rotating refresh token session, and
	// account management. State-changing routes are CSRF-protected.
	var authMW *auth.Middleware
	if authSvc != nil {
		authMW = auth.NewMiddleware(authSvc, logger)
		mux.HandleFunc("GET /api/v1/auth/{provider}/login", authLoginHandler(authSvc))
		mux.Handle("GET /api/v1/auth/{provider}/link", authMW.RequireUser(authLinkHandler(authSvc)))
		mux.HandleFunc("GET /api/v1/auth/{provider}/callback", authCallbackHandler(authSvc))
		mux.Handle("POST /api/v1/auth/logout",
			auth.CSRF(csrfOrigins(cfg))(http.HandlerFunc(authLogoutHandler(authSvc))))
		mux.Handle("GET /api/v1/auth/me",
			authMW.RequireUser(http.HandlerFunc(authMeHandler(authSvc))))

		mux.Handle("PATCH /api/v1/account",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(http.HandlerFunc(accountUpdateHandler(authSvc)))))
		mux.Handle("DELETE /api/v1/account",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(http.HandlerFunc(accountDeleteHandler(authSvc)))))
		mux.Handle("DELETE /api/v1/account/identities/{provider}",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(http.HandlerFunc(identityUnlinkHandler(authSvc)))))

		// Admin RBAC API: every route requires the session plus the
		// matching permission; mutations are additionally CSRF-protected.
		mux.Handle("GET /api/v1/admin/permissions",
			authMW.RequireUser(authMW.RequirePermission(auth.PermRoleView)(http.HandlerFunc(adminPermissionsHandler(authSvc)))))
		mux.Handle("GET /api/v1/admin/roles",
			authMW.RequireUser(authMW.RequirePermission(auth.PermRoleView)(http.HandlerFunc(adminListRolesHandler(authSvc)))))
		mux.Handle("GET /api/v1/admin/roles/{id}",
			authMW.RequireUser(authMW.RequirePermission(auth.PermRoleView)(http.HandlerFunc(adminGetRoleHandler(authSvc)))))
		mux.Handle("POST /api/v1/admin/roles",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(authMW.RequirePermission(auth.PermRoleCreate)(http.HandlerFunc(adminCreateRoleHandler(authSvc))))))
		mux.Handle("PATCH /api/v1/admin/roles/{id}",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(authMW.RequirePermission(auth.PermRoleUpdate)(http.HandlerFunc(adminUpdateRoleHandler(authSvc))))))
		mux.Handle("DELETE /api/v1/admin/roles/{id}",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(authMW.RequirePermission(auth.PermRoleDelete)(http.HandlerFunc(adminDeleteRoleHandler(authSvc))))))
		mux.Handle("GET /api/v1/admin/users",
			authMW.RequireUser(authMW.RequirePermission(auth.PermUserSearch)(http.HandlerFunc(adminSearchUsersHandler(authSvc)))))
		mux.Handle("GET /api/v1/admin/users/{id}",
			authMW.RequireUser(authMW.RequirePermission(auth.PermUserView)(http.HandlerFunc(adminGetUserHandler(authSvc)))))
		mux.Handle("PUT /api/v1/admin/users/{id}/roles",
			auth.CSRF(csrfOrigins(cfg))(authMW.RequireUser(authMW.RequirePermission(auth.PermUserAssignRole)(http.HandlerFunc(adminSetUserRolesHandler(authSvc))))))
	}

	// Combinatorial SVG avatars (public, deterministic, injection-free).
	mux.HandleFunc("GET /api/v1/avatars/preview", avatarPreviewHandler)
	if authSvc != nil {
		mux.HandleFunc("GET /api/v1/avatars/{userID}", avatarUserHandler(authSvc))
	}

	// Minimal server-rendered web UI (home, login, account pages).
	web.New(web.Options{
		Auth:           authMW,
		Service:        authSvc,
		GoogleEnabled:  authSvc != nil && authSvc.Enabled(domain.ProviderGoogle),
		DiscordEnabled: authSvc != nil && authSvc.Enabled(domain.ProviderDiscord),
		CookieSecure:   cfg.CookieSecure,
	}).Register(mux)

	// RFC 9457 fallback for unknown routes.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		WriteProblem(w, http.StatusNotFound, "Not Found",
			"The requested resource does not exist.")
	})

	var handler http.Handler = mux
	handler = CORS(cfg.CORSAllowedOrigins)(handler)
	handler = SecurityHeaders()(handler)
	handler = Recovery(logger)(handler)
	handler = Logging(logger)(handler)
	handler = withRequestID(handler)
	return handler
}

// csrfOrigins builds the CSRF origin allowlist: the configured CORS
// allowlist plus the service's own public origin.
func csrfOrigins(cfg config.Config) []string {
	origins := make([]string, 0, len(cfg.CORSAllowedOrigins)+1)
	origins = append(origins, cfg.CORSAllowedOrigins...)
	if parsed, err := url.Parse(cfg.PublicBaseURL); err == nil && parsed.Host != "" {
		origins = append(origins, parsed.Scheme+"://"+parsed.Host)
	}
	return origins
}
