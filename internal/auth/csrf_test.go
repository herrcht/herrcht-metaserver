package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// okHandler records that the middleware let the request through.
func okHandler(reached *bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached = true
		w.WriteHeader(http.StatusNoContent)
	})
}

func TestCSRFAllowsSafeMethodsWithoutToken(t *testing.T) {
	reached := false
	handler := CSRF([]string{"https://app.example.com"})(okHandler(&reached))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/anything", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !reached || rec.Code != http.StatusNoContent {
		t.Errorf("GET through CSRF middleware = reached %v, status %d; want passthrough", reached, rec.Code)
	}
}

func TestCSRFRejectsUnlistedOrigin(t *testing.T) {
	reached := false
	handler := CSRF([]string{"https://app.example.com"})(okHandler(&reached))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if reached {
		t.Errorf("POST with unlisted origin reached the handler")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if ct := rec.Header().Get("Content-Type"); ct == "" {
		t.Errorf("Content-Type is empty for CSRF rejection")
	}
}

func TestCSRFAllowsListedOrigin(t *testing.T) {
	reached := false
	handler := CSRF([]string{"https://app.example.com"})(okHandler(&reached))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !reached || rec.Code != http.StatusNoContent {
		t.Errorf("POST with listed origin = reached %v, status %d; want passthrough", reached, rec.Code)
	}
}

func TestCSRFAllowsSameHostOrigin(t *testing.T) {
	// The service's own origin is not in the configured allowlist but
	// matches the request host: same-origin requests are acceptable.
	reached := false
	handler := CSRF([]string{"https://app.example.com"})(okHandler(&reached))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Host = "localhost:8080"
	req.Header.Set("Origin", "http://localhost:8080")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !reached || rec.Code != http.StatusNoContent {
		t.Errorf("same-origin POST = reached %v, status %d; want passthrough", reached, rec.Code)
	}
}

func TestCSRFAllowsListedRefererWhenOriginAbsent(t *testing.T) {
	reached := false
	handler := CSRF([]string{"https://app.example.com"})(okHandler(&reached))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Referer", "https://app.example.com/some/page")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if !reached || rec.Code != http.StatusNoContent {
		t.Errorf("POST with listed referer = reached %v, status %d; want passthrough", reached, rec.Code)
	}
}

func TestCSRFRejectsUnlistedReferer(t *testing.T) {
	reached := false
	handler := CSRF([]string{"https://app.example.com"})(okHandler(&reached))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("Referer", "https://evil.example.com/page")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if reached || rec.Code != http.StatusForbidden {
		t.Errorf("POST with unlisted referer = reached %v, status %d; want 403", reached, rec.Code)
	}
}

func TestCSRFDoubleSubmitFallback(t *testing.T) {
	// No Origin/Referer (non-browser client): the double-submit token is
	// required and must match the cookie exactly.
	handler := CSRF(nil)(okHandler(new(bool)))

	// Missing token entirely.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST without any CSRF material = %d, want %d", rec.Code, http.StatusForbidden)
	}

	// Matching cookie + header.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "token-abc"})
	req.Header.Set("X-CSRF-Token", "token-abc")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Errorf("POST with matching double-submit = %d, want %d", rec.Code, http.StatusNoContent)
	}

	// Mismatched header.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: CSRFCookieName, Value: "token-abc"})
	req.Header.Set("X-CSRF-Token", "token-xyz")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST with mismatched double-submit = %d, want %d", rec.Code, http.StatusForbidden)
	}

	// Header without cookie.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.Header.Set("X-CSRF-Token", "token-abc")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST with header but no cookie = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestNormalizeOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://App.Example.com/path": "https://app.example.com",
		"http://localhost:8080":        "http://localhost:8080",
		"not a url":                    "",
		"":                             "",
		"/relative":                    "",
	} {
		if got := NormalizeOrigin(in); got != want {
			t.Errorf("NormalizeOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}
