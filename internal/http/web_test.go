package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

func TestWebHomeUnauthenticated(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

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
	if strings.Contains(body, `class="user-menu-name"`) || strings.Contains(body, `id="logout-form"`) {
		t.Errorf("unauthenticated home page renders an authenticated header")
	}
	if strings.Contains(body, "Ada Lovelace") {
		t.Errorf("unauthenticated home page renders a profile")
	}
	// The signed-out header exposes the compact user-circle icon menu
	// with Preferences and Sign in.
	for _, fragment := range []string{
		`class="user-menu-trigger user-menu-trigger-guest"`,
		`class="user-circle-icon"`,
		`data-user-menu-dropdown`,
		`href="/preferences"`,
		`href="/login"`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("unauthenticated header is missing %q", fragment)
		}
	}
}

func TestWebHomeAuthenticated(t *testing.T) {
	rig := newTestRig(t)

	loginRec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, loginRec)
	csrf := findCookie(t, cookies, auth.CSRFCookieName)
	if csrf == nil {
		t.Fatalf("CSRF cookie not set after login")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	// The internal profile is rendered.
	if !strings.Contains(body, "Ada Lovelace") {
		t.Errorf("home page is missing the display name")
	}
	userID := onlyUserID(t, rig)
	// Both the header and the home profile use the same circular avatar
	// endpoint keyed by the account UUID.
	if !strings.Contains(body, `<img class="header-avatar" src="/api/v1/avatars/`+userID+`"`) {
		t.Errorf("home page header is missing the internal avatar img: %s", body)
	}
	if !strings.Contains(body, `<img class="avatar-preview avatar-home" src="/api/v1/avatars/`+userID+`"`) {
		t.Errorf("home page profile is missing the circular internal avatar img")
	}
	// No external provider avatar URLs are rendered anymore.
	if strings.Contains(body, "example.com/avatar.png") || strings.Contains(body, "cdn.discordapp.com") {
		t.Errorf("home page renders an external provider avatar")
	}
	// The authenticated header trigger carries the avatar, the display
	// name, and a chevron (no literal "Account" label); its dropdown
	// links to Account settings, Preferences, and Log out with proper
	// menu semantics.
	for _, fragment := range []string{
		`class="user-menu-trigger"`,
		`data-user-menu-trigger aria-haspopup="menu" aria-expanded="false"`,
		`class="header-avatar"`,
		`class="user-menu-name">Ada Lovelace</span>`,
		`class="user-menu-chevron"`,
		`id="user-menu-dropdown" role="menu" data-user-menu-dropdown hidden`,
		`href="/account">Account settings</a>`,
		`href="/preferences">Preferences</a>`,
		`role="separator"`,
		`id="logout-form" class="menu-form" data-logout-form`,
		`>Log out</button>`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("authenticated header is missing %q", fragment)
		}
	}
	if strings.Contains(body, `class="account-pill"`) {
		t.Errorf("authenticated header still renders the old Account pill")
	}
	if strings.Contains(body, `>Account</`) || strings.Contains(body, `>Conta</`) {
		t.Errorf("authenticated header renders a literal Account trigger label")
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
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: auth.AccessTokenCookieName, Value: "garbage-value"})
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if strings.Contains(rec.Body.String(), `class="user-menu-name"`) || strings.Contains(rec.Body.String(), `id="logout-form"`) {
		t.Errorf("stale session rendered as authenticated")
	}
	found := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == auth.AccessTokenCookieName && cookie.MaxAge < 0 {
			found = true
		}
	}
	if !found {
		t.Errorf("stale session cookie was not cleared")
	}
}

func TestWebLoginPage(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/login?return_to=%2Fservers", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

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
	// Both providers are configured on this rig.
	if !strings.Contains(body, "Continue with Discord") {
		t.Errorf("login page is missing the Discord button")
	}
	// No error query parameter: no error banner.
	if strings.Contains(body, `role="alert"`) {
		t.Errorf("login page shows an error without ?error=")
	}
}

func TestWebLoginPageErrors(t *testing.T) {
	rig := newTestRig(t)

	tests := []struct {
		code     string
		contains string
		absent   string
	}{
		{code: "unverified_account", contains: "not verified"},
		{code: "invalid_state", contains: "expired or was invalid"},
		{code: "access_denied", contains: "cancelled"},
		{code: "session_expired", contains: "session has ended"},
		{code: "auth_failed", contains: "Sign-in failed"},
		{code: "bogus-code", contains: "Sign-in failed", absent: "bogus-code"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/login?error="+tt.code, nil)
			rec := httptest.NewRecorder()
			rig.handler.ServeHTTP(rec, req)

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
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/login?return_to=https%3A%2F%2Fevil.example.com", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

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

	// The account page redirects to the login page.
	req = httptest.NewRequest(http.MethodGet, "/account", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Errorf("account without auth config = %d, want %d", rec.Code, http.StatusFound)
	}
}

// --- Account page ---

func TestWebAccountRedirectsWhenUnauthenticated(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/login?return_to=%2Faccount" {
		t.Errorf("Location = %q, want /login?return_to=%%2Faccount", got)
	}
}

func TestWebAccountPageAuthenticated(t *testing.T) {
	rig := newTestRig(t)

	loginRec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, loginRec)

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	userID := onlyUserID(t, rig)
	// Profile, avatar, and the embedded part catalog.
	if !strings.Contains(body, "Ada Lovelace") {
		t.Errorf("account page is missing the display name")
	}
	if !strings.Contains(body, `src="/api/v1/avatars/`+userID+`"`) {
		t.Errorf("account page is missing the avatar img")
	}
	if !strings.Contains(body, "AVATAR_CATALOG") {
		t.Errorf("account page is missing the embedded avatar catalog")
	}
	if !strings.Contains(body, `"background"`) || !strings.Contains(body, `"headgear"`) {
		t.Errorf("account page catalog is missing categories")
	}
	// Linked accounts section: Google linked, Discord not.
	if !strings.Contains(body, "Linked accounts") {
		t.Errorf("account page is missing the linked accounts section")
	}
	if !strings.Contains(body, `data-unlink="google"`) {
		t.Errorf("account page is missing the Google unlink button")
	}
	if !strings.Contains(body, `href="/api/v1/auth/discord/link"`) {
		t.Errorf("account page is missing the Discord link button")
	}
	// With only one linked provider, the unlink button is disabled.
	if !strings.Contains(body, "disabled") {
		t.Errorf("account page does not disable the unlink button for the last provider")
	}
	// Delete account action and logout.
	if !strings.Contains(body, `id="delete-account"`) || !strings.Contains(body, "Delete account") {
		t.Errorf("account page is missing the delete account action")
	}
	if !strings.Contains(body, `id="session-logout-form" data-logout-form`) {
		t.Errorf("account page is missing the Session logout form")
	}
	// No tokens are rendered.
	for _, forbidden := range []string{"http-test-refresh-token", "http-test-access-token"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("account page exposes %q", forbidden)
		}
	}
}

func TestWebAccountPageProfileDetailsAndPreferences(t *testing.T) {
	rig := newTestRig(t)
	loginRec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, loginRec)
	userID := onlyUserID(t, rig)

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()

	// Account identifier is the UUIDv4 rendered read-only with a copy
	// action, and the role badge reflects the baseline USER role.
	for _, fragment := range []string{
		`id="account-id"`,
		`value="` + userID + `"`,
		`readonly`,
		`id="copy-id"`,
		`>Copy</button>`,
		`class="badge">User</span>`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("account page is missing %q", fragment)
		}
	}
	// Theme and language preferences moved to the standalone
	// /preferences page and are no longer part of the account page.
	for _, fragment := range []string{
		`data-theme-set`,
		`data-lang-set`,
		`class="segmented"`,
	} {
		if strings.Contains(body, fragment) {
			t.Errorf("account page still renders preference control %q", fragment)
		}
	}
	// The account page links to the separate preferences page from the
	// header dropdown.
	if !strings.Contains(body, `href="/preferences">Preferences</a>`) {
		t.Errorf("account page header is missing the Preferences menu item")
	}

	// The shared header no longer carries preference selectors and uses
	// the avatar + display name trigger.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	homeRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(homeRec, req)
	homeBody := homeRec.Body.String()
	if strings.Contains(homeBody, `data-theme-set`) || strings.Contains(homeBody, `data-lang-set`) {
		t.Errorf("home page header still renders theme/language selectors")
	}
	for _, fragment := range []string{
		`class="user-menu-trigger"`,
		`class="header-avatar"`,
		`class="user-menu-name">Ada Lovelace</span>`,
	} {
		if !strings.Contains(homeBody, fragment) {
			t.Errorf("home page header is missing %q", fragment)
		}
	}
	// The signed-out header offers the user-circle menu instead of a
	// plain sign-in pill.
	anonRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(anonRec, httptest.NewRequest(http.MethodGet, "/", nil))
	anonBody := anonRec.Body.String()
	if strings.Contains(anonBody, `class="pill-button"`) || strings.Contains(anonBody, `class="account-pill"`) {
		t.Errorf("anonymous header still renders the old pill markup")
	}
	for _, fragment := range []string{
		`class="user-menu-trigger user-menu-trigger-guest"`,
		`class="user-circle-icon"`,
		`href="/preferences">Preferences</a>`,
		`href="/login">Sign in</a>`,
	} {
		if !strings.Contains(anonBody, fragment) {
			t.Errorf("anonymous header is missing %q", fragment)
		}
	}
}

func TestWebPreferencesPageAnonymous(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/preferences", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_theme", Value: "dark"})
	req.AddCookie(&http.Cookie{Name: "metaserver_lang", Value: "pt"})
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<html lang="pt" data-theme="dark"`) {
		t.Errorf("preferences page did not apply SSR cookies: %.200s", body)
	}
	for _, fragment := range []string{
		"Preferências",
		`data-theme-set="light"`,
		`data-theme-set="dark"`,
		`data-theme-set="system"`,
		`data-lang-set="en"`,
		`data-lang-set="pt"`,
		`class="segmented"`,
		`class="user-menu-trigger user-menu-trigger-guest"`,
		`href="/login"`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("anonymous preferences page is missing %q", fragment)
		}
	}
	if strings.Contains(body, `id="logout-form"`) {
		t.Errorf("anonymous preferences page renders the logout form")
	}
	// Anonymous pages keep the localStorage FOUC guard.
	if !strings.Contains(body, "localStorage.getItem('metaserver_theme')") {
		t.Errorf("anonymous preferences page is missing the FOUC theme guard")
	}

	// ?lang= persists the preference cookie for future SSR.
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/preferences?lang=pt", nil))
	if !strings.Contains(rec.Body.String(), `<html lang="pt"`) {
		t.Errorf("preferences ?lang=pt did not localize")
	}
	found := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "metaserver_lang" && cookie.Value == "pt" {
			found = true
		}
	}
	if !found {
		t.Errorf("preferences ?lang=pt did not persist the language cookie")
	}
}

func TestWebPreferencesPageAuthenticated(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)
	userID := onlyUserID(t, rig)
	doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"theme_preference": "dark", "preferred_language": "pt"}, nil)

	req := httptest.NewRequest(http.MethodGet, "/preferences", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_theme", Value: "light"})
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<html lang="pt" data-theme="dark"`) {
		t.Errorf("authenticated preferences page did not use database preferences: %.200s", body)
	}
	for _, fragment := range []string{
		"Preferências",
		`id="user-menu-dropdown"`,
		`class="header-avatar" src="/api/v1/avatars/` + userID + `"`,
		`href="/account">Configurações da conta</a>`,
		`href="/preferences">Preferências</a>`,
		`id="logout-form"`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("authenticated preferences page is missing %q", fragment)
		}
	}
	if strings.Contains(body, "localStorage.getItem('metaserver_theme')") {
		t.Errorf("authenticated preferences page renders the anonymous theme override")
	}
}

func TestWebAccountPageAdminRoleBadgeAndLocalizedCatalog(t *testing.T) {
	rig, cookies, csrf := adminRig(t)
	// Persist Portuguese so the account page and embedded avatar catalog
	// render localized labels.
	doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"preferred_language": "pt"}, nil)

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	for _, fragment := range []string{
		`class="badge badge-admin">ADMIN</span>`,
		"Preferências",
		"Tom de pele",
		`"key":"skin"`,
		`"label":"Fundo"`,
		`"label":"Acessório"`,
		`"color":"#`,
		">Copiar</button>",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("localized admin account page is missing %q", fragment)
		}
	}
	// No English avatar editor labels leak into the Portuguese catalog.
	for _, english := range []string{`"label":"Background"`, `"label":"Skin tone"`, `"label":"Headgear"`, `"label":"Accent"`} {
		if strings.Contains(body, english) {
			t.Errorf("localized account page leaks English label %q", english)
		}
	}
}

func TestWebAccountPageMessages(t *testing.T) {
	rig := newTestRig(t)
	loginRec := performGoogleLogin(t, rig, "/")
	cookies := sessionCookies(t, loginRec)

	tests := []struct {
		query    string
		contains string
		absent   string
	}{
		{query: "?error=identity_already_linked", contains: "already linked to another account"},
		{query: "?error=provider_already_linked", contains: "already links that provider"},
		{query: "?error=unverified_account", contains: "not verified"},
		{query: "?error=bogus-code", contains: "request failed", absent: "bogus-code"},
		{query: "?linked=discord", contains: "Discord account linked successfully"},
		{query: "?linked=evil-value", contains: "", absent: "evil-value"},
		{query: "?welcome=1", contains: "Welcome"},
	}
	for _, tt := range tests {
		t.Run(tt.query, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/account"+tt.query, nil)
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			rig.handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			body := rec.Body.String()
			if tt.contains != "" && !strings.Contains(body, tt.contains) {
				t.Errorf("account page for %q is missing %q", tt.query, tt.contains)
			}
			if tt.absent != "" && strings.Contains(body, tt.absent) {
				t.Errorf("account page reflects the raw query value %q for %q", tt.absent, tt.query)
			}
		})
	}
}

// --- Preferences SSR (theme + language) ---

func TestWebSSRLanguageFromCookie(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_lang", Value: "pt"})
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<html lang="pt"`) {
		t.Errorf("home page is missing the pt lang attribute: %.200s", body)
	}
	// Translated strings (the unauthenticated home blurb in Portuguese).
	if !strings.Contains(body, "catálogo público") {
		t.Errorf("home page is not localized to pt")
	}
	if strings.Contains(body, "public catalog") {
		t.Errorf("home page still contains the English string")
	}
}

func TestWebSSRLanguageFromQueryAndAcceptLanguage(t *testing.T) {
	rig := newTestRig(t)

	// An explicit ?lang= query parameter localizes the page and persists
	// the preference cookie for subsequent SSR renders.
	req := httptest.NewRequest(http.MethodGet, "/?lang=pt", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), `<html lang="pt"`) {
		t.Errorf("?lang=pt did not localize the page")
	}
	var langCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "metaserver_lang" {
			langCookie = cookie
		}
	}
	if langCookie == nil || langCookie.Value != "pt" {
		t.Errorf("?lang=pt did not persist the preference cookie: %+v", langCookie)
	}
	if langCookie.HttpOnly {
		t.Errorf("preference cookie must be readable by the UI")
	}

	// The Accept-Language header is used when no cookie or query exists.
	req = httptest.NewRequest(http.MethodGet, "/login", nil)
	req.Header.Set("Accept-Language", "pt-BR,pt;q=0.9,en;q=0.8")
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `<html lang="pt"`) {
		t.Errorf("Accept-Language pt-BR did not localize the login page")
	}

	// Unregistered values are ignored and fall back to English.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_lang", Value: "fr"})
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `<html lang="en"`) {
		t.Errorf("unregistered language cookie did not fall back to en")
	}
}

func TestWebSSRThemeFromCookie(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_theme", Value: "dark"})
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if !strings.Contains(rec.Body.String(), `<html lang="en" data-theme="dark"`) {
		t.Errorf("theme cookie did not render data-theme=dark: %.200s", rec.Body.String())
	}

	// Invalid theme values are ignored; the default (system) applies.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_theme", Value: "neon"})
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `data-theme="system"`) {
		t.Errorf("invalid theme cookie did not fall back to system")
	}
}

func TestWebSSRDatabasePreferencesWinForAuthenticatedUsers(t *testing.T) {
	rig := newTestRig(t)

	// Store dark/pt preferences on the account.
	cookies, csrf := loggedIn(t, rig)
	doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"theme_preference": "dark", "preferred_language": "pt"}, nil)

	// Even with conflicting cookies, the database preferences win.
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.AddCookie(&http.Cookie{Name: "metaserver_lang", Value: "en"})
	req.AddCookie(&http.Cookie{Name: "metaserver_theme", Value: "light"})
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<html lang="pt" data-theme="dark"`) {
		t.Errorf("database preferences did not win over cookies: %.200s", body)
	}
	// Authenticated pages must not run the anonymous FOUC override
	// (the DB theme is authoritative).
	if strings.Contains(body, "localStorage.getItem('metaserver_theme')") {
		t.Errorf("authenticated page renders the anonymous localStorage theme override")
	}
}

func TestWebStaticAssets(t *testing.T) {
	rig := newTestRig(t)

	for path, contentType := range map[string]string{
		"/static/style.css": "text/css",
		"/static/app.js":    "text/javascript",
	} {
		rec := httptest.NewRecorder()
		rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, http.StatusOK)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, contentType) {
			t.Errorf("GET %s Content-Type = %q, want %q", path, ct, contentType)
		}
		if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "public") {
			t.Errorf("GET %s Cache-Control = %q, want a public policy", path, cc)
		}
	}

	// The shared script wires the top-right user menu: click/tap toggle,
	// outside-click/Escape close, and hover-muted suppression so an
	// explicit close is not undone by the CSS hover-open rule.
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	appJS := rec.Body.String()
	for _, fragment := range []string{
		"initUserMenu()",
		"[data-user-menu-trigger]",
		"[data-user-menu-dropdown]",
		"is-hover-muted",
	} {
		if !strings.Contains(appJS, fragment) {
			t.Errorf("app.js is missing %q", fragment)
		}
	}

	// The admin script disables the edit action for the immutable ADMIN
	// role (with an explanatory tooltip) and renders the dedicated
	// immutable badge.
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/admin.js", nil))
	adminJS := rec.Body.String()
	for _, fragment := range []string{
		"role.code === 'ADMIN'",
		"aria-disabled",
		"cannot_edit_admin",
		"i18n.immutable",
	} {
		if !strings.Contains(adminJS, fragment) {
			t.Errorf("admin.js is missing %q", fragment)
		}
	}

	// The stylesheet carries the exact breakpoint specification and the
	// theme token structure.
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/style.css", nil))
	css := rec.Body.String()
	for _, fragment := range []string{
		"@media (max-width: 575.98px)",
		"@media (min-width: 576px) and (max-width: 767.98px)",
		"@media (min-width: 768px) and (max-width: 991.98px)",
		"@media (min-width: 992px) and (max-width: 1199.98px)",
		"@media (min-width: 1200px)",
		"@media (prefers-color-scheme: dark)",
		`[data-theme="dark"]`,
		"--bg:",
		"--surface:",
		"--text:",
		"--muted:",
		"--border:",
		"--primary:",
		"--error:",
		"--success:",
	} {
		if !strings.Contains(css, fragment) {
			t.Errorf("style.css is missing %q", fragment)
		}
	}
	// The redesign primitives: segmented controls, circular color
	// swatches, a sticky avatar preview pane, and monospace account IDs.
	for _, fragment := range []string{
		"ui-monospace, SFMono-Regular, Menlo, monospace",
		".segmented",
		".segment",
		".part-swatch",
		"position: sticky",
		".avatar-layout",
	} {
		if !strings.Contains(css, fragment) {
			t.Errorf("style.css is missing redesign fragment %q", fragment)
		}
	}
	// The unified button system (base + variants + disabled state), the
	// top-right user menu dropdown, its pointer-device hover-open support,
	// the invisible hover bridge across the trigger/dropdown gap, and the
	// always-visible guarantee for click-opened menus.
	for _, fragment := range []string{
		".button.ghost",
		".button:disabled",
		`[aria-disabled="true"]`,
		".user-dropdown",
		".user-dropdown::before",
		".user-menu.is-open .user-dropdown",
		".user-menu-trigger-guest",
		"is-hover-muted",
		"@media (hover: hover) and (pointer: fine)",
	} {
		if !strings.Contains(css, fragment) {
			t.Errorf("style.css is missing button/menu fragment %q", fragment)
		}
	}
}

// --- Admin RBAC page ---

func TestWebAdminPageRedirectsWhenUnauthenticated(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/rbac", nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/login?return_to=%2Fadmin%2Frbac" {
		t.Errorf("Location = %q, want /login?return_to=%%2Fadmin%%2Frbac", got)
	}
}

func TestWebAdminPageForbiddenWithoutPermission(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig) // no roles

	req := httptest.NewRequest(http.MethodGet, "/admin/rbac", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if !strings.Contains(rec.Body.String(), "do not have permission") {
		t.Errorf("403 page is missing the forbidden message")
	}
}

func TestWebAdminPageForAdmins(t *testing.T) {
	rig, cookies, _ := adminRig(t)

	req := httptest.NewRequest(http.MethodGet, "/admin/rbac", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	// The page shell, the embedded RBAC payload, and the scripts.
	if !strings.Contains(body, "Administration") {
		t.Errorf("admin page is missing the heading")
	}
	if !strings.Contains(body, "MS_RBAC") {
		t.Errorf("admin page is missing the RBAC payload")
	}
	if !strings.Contains(body, `"ADMIN"`) || !strings.Contains(body, "ROLE_VIEW") {
		t.Errorf("admin page payload is missing the seeded roles/permissions")
	}
	if !strings.Contains(body, `"immutable":"System · Immutable"`) || !strings.Contains(body, `"system":"System"`) {
		t.Errorf("admin page payload is missing the immutable role labels")
	}
	if !strings.Contains(body, `id="roles-list"`) || !strings.Contains(body, `id="user-search-input"`) {
		t.Errorf("admin page is missing the roles/user sections")
	}
	if !strings.Contains(body, `/static/admin.js`) {
		t.Errorf("admin page is missing the admin script")
	}
	// The shared header user menu contains the Admin entry.
	if !strings.Contains(body, `href="/admin/rbac"`) {
		t.Errorf("admin page header is missing the Admin nav link")
	}

	// The home page shows the Admin nav entry for admins...
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `href="/admin/rbac"`) {
		t.Errorf("home page is missing the Admin nav link for admins")
	}
}

func TestWebAdminNavHiddenForNonAdmins(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig) // no roles

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if strings.Contains(rec.Body.String(), `href="/admin/rbac"`) {
		t.Errorf("home page shows the Admin nav link to a user without admin permissions")
	}
}

func TestWebAdminPageLocalized(t *testing.T) {
	rig, cookies, csrf := adminRig(t)

	// The database language preference wins for authenticated users:
	// persist pt, then the admin page must render localized.
	doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"preferred_language": "pt"}, nil)

	req := httptest.NewRequest(http.MethodGet, "/admin/rbac", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<html lang="pt"`) {
		t.Errorf("admin page is missing the pt lang attribute")
	}
	if !strings.Contains(body, "Administração") {
		t.Errorf("admin page is not localized to pt")
	}
}
