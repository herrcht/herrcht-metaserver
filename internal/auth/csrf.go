package auth

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
)

// CSRF returns middleware protecting state-changing endpoints (and reusable
// by future vote/comment routes) with two complementary checks:
//
//  1. Origin/Referer allowlist: browsers always send Origin on cross-site
//     POSTs; the origin must be explicitly allowlisted (or identical to the
//     request's own host, which cannot be forged cross-site).
//  2. Double-submit token: clients that send neither header (non-browser
//     callers) must mirror the metaserver_csrf cookie value in the
//     X-CSRF-Token header.
//
// Safe methods (GET, HEAD, OPTIONS, TRACE) pass through untouched.
func CSRF(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := normalizeOrigins(allowedOrigins)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isSafeMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}
			if !csrfValid(r, allowed) {
				WriteProblem(w, http.StatusForbidden, "Forbidden",
					"CSRF validation failed for this state-changing request.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// isSafeMethod reports whether the method is defined as safe by RFC 9110.
func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// csrfValid applies the origin/referer allowlist or the double-submit
// token fallback.
func csrfValid(r *http.Request, allowed map[string]struct{}) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		if normalized := NormalizeOrigin(origin); normalized != "" {
			if _, ok := allowed[normalized]; ok {
				return true
			}
			// Same-origin requests (Origin host matches the request host)
			// are always acceptable; a cross-site attacker cannot forge
			// both headers to point at the victim's host.
			return originHost(origin) == r.Host
		}
		return false
	}
	if referer := r.Header.Get("Referer"); referer != "" {
		parsed, err := url.Parse(referer)
		if err != nil || parsed.Host == "" {
			return false
		}
		normalized := NormalizeOrigin(parsed.Scheme + "://" + parsed.Host)
		_, ok := allowed[normalized]
		return ok
	}
	// Neither header present: require the double-submit CSRF token.
	cookie, err := r.Cookie(CSRFCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	header := r.Header.Get("X-CSRF-Token")
	if header == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header), []byte(cookie.Value)) == 1
}

// NormalizeOrigin reduces an origin or URL to "scheme://host[:port]" for
// allowlist comparison. It returns the empty string for invalid input.
func NormalizeOrigin(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
}

// originHost extracts the "host[:port]" portion of an origin for the
// same-origin check.
func originHost(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return parsed.Host
}

// normalizeOrigins builds the allowlist set.
func normalizeOrigins(origins []string) map[string]struct{} {
	allowed := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		if normalized := NormalizeOrigin(origin); normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}
	return allowed
}
