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

	// Stateless OIDC/OAuth2 authentication API.
	var authMW *auth.Middleware
	if authSvc != nil {
		authMW = auth.NewMiddleware(authSvc, logger)
		mux.HandleFunc("GET /api/v1/auth/{provider}/login", authLoginHandler(authSvc))
		mux.HandleFunc("GET /api/v1/auth/{provider}/callback", authCallbackHandler(authSvc))
		mux.Handle("POST /api/v1/auth/logout",
			auth.CSRF(csrfOrigins(cfg))(http.HandlerFunc(authLogoutHandler(authSvc))))
		mux.Handle("GET /api/v1/auth/me",
			authMW.RequireUser(http.HandlerFunc(authMeHandler)))
	}

	// Minimal server-rendered web UI (home + login pages).
	web.New(web.Options{
		Auth:           authMW,
		GoogleEnabled:  authSvc != nil && authSvc.Enabled(domain.ProviderGoogle),
		DiscordEnabled: authSvc != nil && authSvc.Enabled(domain.ProviderDiscord),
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
