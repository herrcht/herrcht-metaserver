package http

import (
	"context"
	"encoding/json"
	"net/http"
)

// Pinger is implemented by anything that can verify downstream readiness,
// such as the database handle.
type Pinger interface {
	Ping(ctx context.Context) error
}

// healthzHandler always reports liveness: if the process is up and able to
// serve, it is healthy.
func healthzHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// readyzHandler reports readiness by pinging the database. It answers
// 200 OK when the database is reachable and 503 Service Unavailable
// (RFC 9457 problem document) otherwise.
func readyzHandler(pinger Pinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := pinger.Ping(r.Context()); err != nil {
			WriteProblem(w, http.StatusServiceUnavailable,
				"Service Unavailable", "Dependency check failed.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	}
}

// writeJSON encodes v as a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
