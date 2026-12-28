package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

func TestWebHomeUnauthenticated(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `href="/login"`) || !strings.Contains(body, "Sign in") {
		t.Errorf("unauthenticated home page is missing the sign-in link")
	}
	if strings.Contains(body, "Log out") {
		t.Errorf("unauthenticated home page renders the logout form")
	}
	if strings.Contains(body, "Ada Lovelace") {
		t.Errorf("unauthenticated home page renders a profile")
	}
}

func TestWebHomeAuthenticated(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	loginRec := performGoogleLogin(t, handler, f, "/")
	cookies := loginRec.Result().Cookies()
	csrf := findCookie(t, cookies, "metaserver_csrf")
	if csrf == nil {
		t.Fatalf("CSRF cookie not set after login")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	// The minimal profile is rendered.
	if !strings.Contains(body, "Ada Lovelace") {
		t.Errorf("home page is missing the display name")
	}
	if !strings.Contains(body, "Provider: google") {
		t.Errorf("home page is missing the provider")
	}
	// The avatar is rendered as an img when present.
	if !strings.Contains(body, `<img src="https://example.com/avatar.png"`) {
		t.Errorf("home page is missing the avatar img")
	}
	// The logout form and the injected CSRF meta tag are present.
	if !strings.Contains(body, `id="logout-form"`) || !strings.Contains(body, "Log out") {
		t.Errorf("home page is missing the logout form")
	}
	if !strings.Contains(body, `name="csrf-token" content="`+csrf.Value+`"`) {
		t.Errorf("home page does not inject the CSRF token meta tag")
	}
	// Provider tokens must never appear in the rendered HTML.
	for _, forbidden := range []string{"http-test-refresh-token", "http-test-access-token", "id_token"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("home page exposes %q", forbidden)
		}
	}
}

func TestWebHomeClearsStaleCookie(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_session", Value: "garbage-value"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if strings.Contains(rec.Body.String(), "Log out") {
		t.Errorf("stale session rendered as authenticated")
	}
	found := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "metaserver_session" && cookie.MaxAge < 0 {
			found = true
		}
	}
	if !found {
		t.Errorf("stale session cookie was not cleared")
	}
}

func TestWebLoginPage(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/login?return_to=%2Fservers", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Continue with Google") {
		t.Errorf("login page is missing the Google button")
	}
	// The validated return path is propagated (URL-encoded) into the
	// provider login URLs.
	if !strings.Contains(body, `href="/api/v1/auth/google/login?return_to=%2Fservers"`) {
		t.Errorf("login page does not propagate return_to: %s", body)
	}
	// Discord is not configured on this service: the button is disabled.
	if !strings.Contains(body, "Continue with Discord") || !strings.Contains(body, "not configured") {
		t.Errorf("login page does not disable the unconfigured Discord provider")
	}
	if strings.Contains(body, `href="/api/v1/auth/discord/login`) {
		t.Errorf("unconfigured Discord provider renders a live link")
	}
	// No error query parameter: no error banner.
	if strings.Contains(body, `role="alert"`) {
		t.Errorf("login page shows an error without ?error=")
	}
}

func TestWebLoginPageErrors(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	tests := []struct {
		code     string
		contains string
		absent   string
	}{
		{code: "unverified_account", contains: "not verified"},
		{code: "invalid_state", contains: "expired or was invalid"},
		{code: "access_denied", contains: "cancelled"},
		{code: "auth_failed", contains: "Sign-in failed"},
		{code: "bogus-code", contains: "Sign-in failed", absent: "bogus-code"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/login?error="+tt.code, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tt.contains) {
				t.Errorf("login page for error %q is missing %q", tt.code, tt.contains)
			}
			if tt.absent != "" && strings.Contains(body, tt.absent) {
				t.Errorf("login page reflects the raw error value %q", tt.absent)
			}
		})
	}
}

func TestWebLoginPageFallsBackOnInvalidReturnTo(t *testing.T) {
	f := newFakeOIDC(t)
	handler, _ := newAuthTestRouter(t, f, 0)

	req := httptest.NewRequest(http.MethodGet, "/login?return_to=https%3A%2F%2Fevil.example.com", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if strings.Contains(body, "evil.example.com") {
		t.Errorf("login page propagates an open-redirect return_to")
	}
	if !strings.Contains(body, `href="/api/v1/auth/google/login?return_to=%2F"`) {
		t.Errorf("login page does not fall back to the site root")
	}
}

func TestWebLoginWithoutAuthConfig(t *testing.T) {
	// With no auth service at all, both provider buttons are disabled and
	// the home page renders the unauthenticated view.
	db, err := storage.Open(context.Background(), storage.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	handler := NewRouter(testConfig(), testLogger(), db, nil)

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Continue with Google") || !strings.Contains(body, "not configured") {
		t.Errorf("login page does not disable Google when unconfigured")
	}
	if strings.Contains(body, `href="/api/v1/auth/google/login`) {
		t.Errorf("unconfigured Google provider renders a live link")
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Sign in") {
		t.Errorf("home without auth config = %d %q", rec.Code, "missing sign-in")
	}
}
