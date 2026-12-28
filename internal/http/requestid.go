package http

import (
	"context"
	"net/http"
)

// requestIDKey is the context key for the per-request identifier.
type requestIDKey struct{}

// withRequestIDCtx stores the request ID in the request context.
func withRequestIDCtx(r *http.Request, id string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id))
}

// requestIDFromCtx reads the request ID from the context, or returns an
// empty string when absent.
func requestIDFromCtx(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		return id
	}
	return ""
}
