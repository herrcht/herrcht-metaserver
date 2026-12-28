package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

// sessionKey is the context key under which an authenticated Session is
// stored by the middleware.
type sessionKey struct{}

// Middleware adapts the authentication Service to HTTP handlers.
type Middleware struct {
	svc    *Service
	logger *slog.Logger
}

// NewMiddleware builds the auth middleware for a service.
func NewMiddleware(svc *Service, logger *slog.Logger) *Middleware {
	if logger == nil {
		logger = slog.Default()
	}
	return &Middleware{svc: svc, logger: logger}
}

// UserFromContext returns the authenticated session stored by RequireUser.
func UserFromContext(ctx context.Context) (*Session, bool) {
	session, ok := ctx.Value(sessionKey{}).(*Session)
	return session, ok
}

// RequireUser authenticates the request via the internal credentials
// (access JWT, rotating refresh token), transparently rotating the token
// pair when the access JWT has expired. Accounts deleted since token
// issuance are rejected immediately. Unauthenticated requests receive an
// RFC 9457 401 problem document — or a 302 redirect to /login for browser
// navigations (Accept: text/html) — and any stale auth cookies are
// cleared.
func (m *Middleware) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := m.authenticate(w, r)
		if err != nil {
			m.clearAuth(w)
			if errors.Is(err, ErrInternal) {
				WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
					"The server encountered an unexpected condition.")
				return
			}
			if wantsHTMLNavigation(r) {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
				"Authentication is required or has expired.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)))
	})
}

// OptionalUser injects the authenticated session into the request context
// when valid credentials are present and never rejects the request. Stale
// cookies are cleared so browsers do not keep retrying dead sessions;
// internal (non-auth) failures render anonymously without destroying
// cookies that may still be valid once the dependency recovers.
func (m *Middleware) OptionalUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := m.authenticate(w, r)
		if err == nil && session != nil {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionKey{}, session)))
			return
		}
		if err == nil || errors.Is(err, ErrUnauthenticated) {
			m.clearAuth(w)
		}
		next.ServeHTTP(w, r)
	})
}

// authenticate runs the credential check and writes any rotated cookies.
// Internal (non-auth) failures are surfaced so callers can answer 500
// instead of silently logging the user out.
func (m *Middleware) authenticate(w http.ResponseWriter, r *http.Request) (*Session, error) {
	session, rotated, err := m.svc.Authenticate(r.Context(), r)
	for _, cookie := range rotated {
		http.SetCookie(w, cookie)
	}
	if err != nil {
		return nil, err
	}
	// Immediate invalidation: the account must still exist even while an
	// access JWT is technically unexpired.
	if err := m.svc.UserActive(r.Context(), session.UserID); err != nil {
		return nil, err
	}
	return session, nil
}

// RequirePermission returns middleware that authorizes the request
// against the authenticated user's effective global permissions. It must
// run after RequireUser (or any middleware that injects the session):
// unauthenticated requests receive an RFC 9457 401, and authenticated
// requests lacking the permission receive an RFC 9457 403 Forbidden.
// The permission set is read fresh from the database on every request,
// so revocations take effect immediately.
func (m *Middleware) RequirePermission(permissionCode string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			session, ok := UserFromContext(r.Context())
			if !ok {
				WriteProblem(w, http.StatusUnauthorized, "Unauthorized",
					"Authentication is required.")
				return
			}
			allowed, err := m.svc.HasPermission(r.Context(), session.UserID, permissionCode)
			if err != nil {
				WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
					"The server encountered an unexpected condition.")
				return
			}
			if !allowed {
				WriteProblem(w, http.StatusForbidden, "Forbidden",
					"You do not have permission to perform this action.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// clearAuth writes the cookie-clearing Set-Cookie headers.
func (m *Middleware) clearAuth(w http.ResponseWriter) {
	for _, cookie := range m.svc.ClearCookies() {
		http.SetCookie(w, cookie)
	}
}

// wantsHTMLNavigation reports whether the request looks like a browser
// navigation rather than an API call.
func wantsHTMLNavigation(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

// WriteProblem writes a minimal RFC 9457 problem+json document. It mirrors
// the helper in the HTTP package without creating an import cycle.
func WriteProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail,omitempty"`
	}{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
	})
}
