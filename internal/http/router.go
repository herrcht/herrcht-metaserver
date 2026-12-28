package http

import (
	"log/slog"
	"net/http"

	"github.com/herrcht/herrcht-metaserver/internal/config"
)

// NewRouter builds the metaserver HTTP handler with the full middleware
// chain (request ID, structured logging, panic recovery, security headers,
// strict CORS) and all currently implemented routes.
func NewRouter(cfg config.Config, logger *slog.Logger, pinger Pinger) http.Handler {
	mux := http.NewServeMux()

	// Liveness and readiness probes (container orchestration).
	mux.HandleFunc("GET /healthz", healthzHandler)
	mux.HandleFunc("GET /readyz", readyzHandler(pinger))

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
