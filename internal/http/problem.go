// Package http contains the metaserver router, middleware, and handlers.
package http

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// ProblemDetail is an RFC 9457 (application/problem+json) error document.
type ProblemDetail struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// WriteProblem writes an RFC 9457 problem+json error response.
func WriteProblem(w http.ResponseWriter, status int, title, detail string) {
	problem := ProblemDetail{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
	}
	body, err := json.Marshal(problem)
	if err != nil {
		// Marshaling a fixed struct cannot realistically fail.
		slog.Error("marshal problem response", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
