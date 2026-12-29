package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
)

// doJSON performs a JSON request against the rig and decodes the response
// into body when non-nil.
func doJSON(t *testing.T, rig *testRig, method, path string, cookies []*http.Cookie, csrf string, payload any, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		reader = strings.NewReader(string(data))
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "http://localhost:8080")
	req.Host = "localhost:8080"
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if body != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), body); err != nil {
			t.Fatalf("decode %s %s response: %v (body: %s)", method, path, err, rec.Body.String())
		}
	}
	return rec
}

// loggedIn registers a Google account and returns its cookies plus the
// CSRF token value.
func loggedIn(t *testing.T, rig *testRig) ([]*http.Cookie, string) {
	t.Helper()
	rec := performGoogleLogin(t, rig, "/")
	if rec.Code != http.StatusFound {
		t.Fatalf("login status = %d, want %d", rec.Code, http.StatusFound)
	}
	cookies := sessionCookies(t, rec)
	csrf := findCookie(t, cookies, auth.CSRFCookieName)
	if csrf == nil {
		t.Fatalf("login did not set the CSRF cookie")
	}
	return cookies, csrf.Value
}

func TestAccountUpdateRequiresAuthentication(t *testing.T) {
	rig := newTestRig(t)

	rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", nil, "",
		map[string]any{"display_name": "Nobody"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestAccountUpdateRequiresCSRF(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)

	// No CSRF material at all: rejected before touching the account.
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/account", strings.NewReader(`{"display_name":"Hacker"}`))
	req.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("PATCH without CSRF = %d, want %d", rec.Code, http.StatusForbidden)
	}
	var displayName string
	if err := rig.db.QueryRow(`SELECT display_name FROM users`).Scan(&displayName); err != nil {
		t.Fatalf("query display name: %v", err)
	}
	if displayName != "Ada Lovelace" {
		t.Errorf("display_name = %q, want the original name (request must be rejected)", displayName)
	}
}

func TestAccountUpdateDisplayName(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	var body struct {
		ID          string `json:"id"`
		DisplayName string `json:"display_name"`
	}
	rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"display_name": "  Ada Lovelace  "}, &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	if body.DisplayName != "Ada Lovelace" {
		t.Errorf("display_name = %q, want the trimmed name", body.DisplayName)
	}
	// Persisted in the database.
	var stored string
	if err := rig.db.QueryRow(`SELECT display_name FROM users`).Scan(&stored); err != nil {
		t.Fatalf("query display name: %v", err)
	}
	if stored != "Ada Lovelace" {
		t.Errorf("stored display_name = %q, want the updated name", stored)
	}
}

func TestAccountUpdateDisplayNameValidation(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	for name, payload := range map[string]any{
		"empty":         map[string]any{"display_name": ""},
		"whitespace":    map[string]any{"display_name": "   "},
		"too long":      map[string]any{"display_name": strings.Repeat("x", 41)},
		"html inject":   map[string]any{"display_name": "<script>alert(1)</script>"},
		"quotes":        map[string]any{"display_name": `Bad "Name"`},
		"backslash":     map[string]any{"display_name": "Bad\\Name"},
		"control chars": map[string]any{"display_name": "Bad\nName"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf, payload, nil)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d (body: %s)", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "script") {
				t.Errorf("error response reflects client input: %s", rec.Body.String())
			}
		})
	}
	// The name was never modified by the rejected requests.
	var stored string
	if err := rig.db.QueryRow(`SELECT display_name FROM users`).Scan(&stored); err != nil {
		t.Fatalf("query display name: %v", err)
	}
	if stored != "Ada Lovelace" {
		t.Errorf("stored display_name = %q, want it unchanged", stored)
	}
}

func TestAccountUpdateAvatarConfig(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	newAvatar := map[string]any{
		"background": "ocean",
		"head":       "shield",
		"eyes":       "wink",
		"mouth":      "cat",
		"headgear":   "crown",
		"accent":     "amber",
	}
	var body struct {
		AvatarConfig map[string]string `json:"avatar_config"`
	}
	rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"avatar_config": newAvatar}, &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	if body.AvatarConfig["background"] != "ocean" || body.AvatarConfig["headgear"] != "crown" {
		t.Errorf("avatar_config = %v, want the updated selection", body.AvatarConfig)
	}
	// The avatar endpoint serves the new configuration.
	userID := onlyUserID(t, rig)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/avatars/"+userID, nil)
	avatarRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(avatarRec, req)
	if avatarRec.Code != http.StatusOK {
		t.Fatalf("avatar status = %d, want %d", avatarRec.Code, http.StatusOK)
	}
	if !strings.Contains(avatarRec.Body.String(), "#1D4ED8") { // ocean background
		t.Errorf("avatar SVG does not reflect the new background")
	}
}

func TestAccountUpdateAvatarConfigValidation(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	for name, payload := range map[string]any{
		"unknown part": map[string]any{"avatar_config": map[string]any{
			"background": "kryptonite", "head": "circle", "eyes": "happy",
			"mouth": "smile", "headgear": "none", "accent": "teal",
		}},
		"unknown key": map[string]any{"avatar_config": map[string]any{
			"background": "aurora", "head": "circle", "eyes": "happy",
			"mouth": "smile", "headgear": "none", "accent": "teal", "extra": 1,
		}},
		"missing part": map[string]any{"avatar_config": map[string]any{
			"background": "aurora", "head": "circle", "eyes": "happy", "mouth": "smile",
		}},
		"injection attempt": map[string]any{"avatar_config": map[string]any{
			"background": `"><script>alert(1)</script>`, "head": "circle", "eyes": "happy",
			"mouth": "smile", "headgear": "none", "accent": "teal",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf, payload, nil)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d (body: %s)", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "script") {
				t.Errorf("error response reflects client input: %s", rec.Body.String())
			}
		})
	}
}

func TestAccountUpdateRejectsUnknownFieldsAndEmptyBody(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	for name, payload := range map[string]any{
		"unknown field": map[string]any{"display_name": "Ada", "is_admin": true},
		"empty object":  map[string]any{},
	} {
		t.Run(name, func(t *testing.T) {
			rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf, payload, nil)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
		})
	}
}

func TestAccountDelete(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	// A second identity so the delete cascade has something to clean.
	userID := onlyUserID(t, rig)
	if _, err := rig.db.Exec(`INSERT INTO user_identities (user_id, provider, provider_user_id, created_at)
		VALUES (?, 'discord', 'discord-extra', '2026-01-01T00:00:00.000Z')`, userID); err != nil {
		t.Fatalf("insert extra identity: %v", err)
	}

	rec := doJSON(t, rig, http.MethodDelete, "/api/v1/account", cookies, csrf, nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	// Cascades removed the identities and the refresh tokens.
	for _, table := range []string{"users", "user_identities", "refresh_tokens"} {
		if got := countTable(t, rig, table); got != 0 {
			t.Errorf("%s = %d rows after account deletion, want 0", table, got)
		}
	}
	// All auth cookies are cleared.
	for _, name := range []string{auth.AccessTokenCookieName, auth.RefreshTokenCookieName, auth.CSRFCookieName} {
		cookie := findCookie(t, rec.Result().Cookies(), name)
		if cookie == nil || cookie.MaxAge >= 0 {
			t.Errorf("cookie %q was not cleared: %+v", name, cookie)
		}
	}
	// The old access cookie is now useless: the account is gone.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec = httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("/me with deleted-account cookies = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestAccountDeleteRequiresCSRF(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/account", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("DELETE without CSRF = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if got := countTable(t, rig, "users"); got != 1 {
		t.Errorf("users = %d after unauthenticated delete attempt, want 1", got)
	}
}

// --- Identity unlinking ---

// linkDiscordToAccount links the fake Discord identity to the logged-in
// account and returns the updated cookies.
func linkDiscordToAccount(t *testing.T, rig *testRig, cookies []*http.Cookie) {
	t.Helper()
	rec := performDiscordLink(t, rig, cookies)
	if rec.Code != http.StatusFound {
		t.Fatalf("link callback status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/account?linked=discord" {
		t.Fatalf("link Location = %q, want /account?linked=discord", got)
	}
}

func TestIdentityUnlinkRejectsLastProvider(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	rec := doJSON(t, rig, http.MethodDelete, "/api/v1/account/identities/google", cookies, csrf, nil, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusConflict, rec.Body.String())
	}
	if got := countTable(t, rig, "user_identities"); got != 1 {
		t.Errorf("user_identities = %d, want 1 (the last identity must survive)", got)
	}
}

func TestIdentityUnlinkSuccess(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)
	linkDiscordToAccount(t, rig, cookies)

	if got := countTable(t, rig, "user_identities"); got != 2 {
		t.Fatalf("user_identities = %d after linking, want 2", got)
	}
	rec := doJSON(t, rig, http.MethodDelete, "/api/v1/account/identities/discord", cookies, csrf, nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if got := countTable(t, rig, "user_identities"); got != 1 {
		t.Errorf("user_identities = %d after unlink, want 1", got)
	}
	// /me reflects the removal.
	var body struct {
		Linked []string `json:"linked_providers"`
	}
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/auth/me", cookies, "", nil, &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("/me status = %d, want %d", rec.Code, http.StatusOK)
	}
	if len(body.Linked) != 1 || body.Linked[0] != "google" {
		t.Errorf("linked_providers = %v, want [google]", body.Linked)
	}
}

func TestIdentityUnlinkUnknownProvider(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	// An unlinked (but valid) provider: 404.
	rec := doJSON(t, rig, http.MethodDelete, "/api/v1/account/identities/discord", cookies, csrf, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	// An invalid provider: 404.
	rec = doJSON(t, rig, http.MethodDelete, "/api/v1/account/identities/github", cookies, csrf, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestIdentityUnlinkRequiresCSRF(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)
	linkDiscordToAccount(t, rig, cookies)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/account/identities/discord", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("unlink without CSRF = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if got := countTable(t, rig, "user_identities"); got != 2 {
		t.Errorf("user_identities = %d after rejected unlink, want 2", got)
	}
}

// --- Cross-provider linking flow ---

func TestLinkRequiresAuthentication(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/discord/link", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestLinkFlowSuccess(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)

	linkDiscordToAccount(t, rig, cookies)

	// The account now links both providers.
	userID := onlyUserID(t, rig)
	var providerCount int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id = ?`, userID).Scan(&providerCount); err != nil {
		t.Fatalf("count identities: %v", err)
	}
	if providerCount != 2 {
		t.Errorf("identities = %d, want 2", providerCount)
	}
	// No second account was created.
	if got := countTable(t, rig, "users"); got != 1 {
		t.Errorf("users = %d, want 1", got)
	}
}

func TestLinkFlowIdentityAlreadyLinked(t *testing.T) {
	rig := newTestRig(t)

	// Account A owns the fake Discord identity (discord-sub-777).
	recA := performGoogleLogin(t, rig, "/")
	cookiesA := sessionCookies(t, recA)
	linkDiscordToAccount(t, rig, cookiesA)

	// Account B registers with a *different* Google identity by pointing
	// the fake at another subject, then tries to link the same Discord
	// identity.
	rig.google.setSubject("http-test-sub-B")
	recB := performGoogleLogin(t, rig, "/")
	if recB.Code != http.StatusFound {
		t.Fatalf("second registration status = %d, want %d", recB.Code, http.StatusFound)
	}
	cookiesB := sessionCookies(t, recB)

	rec := performDiscordLink(t, rig, cookiesB)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/account?error=identity_already_linked" {
		t.Errorf("Location = %q, want /account?error=identity_already_linked", got)
	}
	// Account B was not modified.
	accountBID := userIDByIdentity(t, rig, "google", "http-test-sub-B")
	var identityCount int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id = ?`, accountBID).Scan(&identityCount); err != nil {
		t.Fatalf("count identities: %v", err)
	}
	if identityCount != 1 {
		t.Errorf("account B identities = %d, want 1 (rejection must not modify anything)", identityCount)
	}
}

func TestLinkFlowProviderAlreadyLinked(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)
	linkDiscordToAccount(t, rig, cookies)

	// The account already links Discord; linking a different Discord
	// identity must be rejected.
	rig.discord.setSubject("discord-sub-other")
	rec := performDiscordLink(t, rig, cookies)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/account?error=provider_already_linked" {
		t.Errorf("Location = %q, want /account?error=provider_already_linked", got)
	}
	userID := onlyUserID(t, rig)
	var identityCount int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id = ?`, userID).Scan(&identityCount); err != nil {
		t.Fatalf("count identities: %v", err)
	}
	if identityCount != 2 {
		t.Errorf("identities = %d, want 2 (rejection must not modify anything)", identityCount)
	}
}

func TestLinkFlowUnverifiedAccount(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)
	rig.discord.setVerified(boolPtr(false))

	rec := performDiscordLink(t, rig, cookies)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	if got := rec.Result().Header.Get("Location"); got != "/account?error=unverified_account" {
		t.Errorf("Location = %q, want /account?error=unverified_account", got)
	}
}

// --- UI preferences ---

func TestAccountUpdatePreferences(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	var body struct {
		ThemePreference   string `json:"theme_preference"`
		PreferredLanguage string `json:"preferred_language"`
	}
	rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"theme_preference": "dark", "preferred_language": "pt"}, &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	if body.ThemePreference != "dark" || body.PreferredLanguage != "pt" {
		t.Errorf("response = (%q, %q), want (dark, pt)", body.ThemePreference, body.PreferredLanguage)
	}
	// Persisted in the database.
	userID := onlyUserID(t, rig)
	var theme, language string
	if err := rig.db.QueryRow(`SELECT theme_preference, preferred_language FROM users WHERE id = ?`, userID).
		Scan(&theme, &language); err != nil {
		t.Fatalf("query preferences: %v", err)
	}
	if theme != "dark" || language != "pt" {
		t.Errorf("stored preferences = (%q, %q), want (dark, pt)", theme, language)
	}
	// /me exposes them.
	var me struct {
		ThemePreference   string `json:"theme_preference"`
		PreferredLanguage string `json:"preferred_language"`
	}
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/auth/me", cookies, "", nil, &me)
	if rec.Code != http.StatusOK {
		t.Fatalf("/me status = %d, want %d", rec.Code, http.StatusOK)
	}
	if me.ThemePreference != "dark" || me.PreferredLanguage != "pt" {
		t.Errorf("/me preferences = (%q, %q), want (dark, pt)", me.ThemePreference, me.PreferredLanguage)
	}
}

func TestAccountUpdatePreferencesValidation(t *testing.T) {
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)

	for name, payload := range map[string]any{
		"invalid theme":      map[string]any{"theme_preference": "neon"},
		"invalid language":   map[string]any{"preferred_language": "fr"},
		"empty theme":        map[string]any{"theme_preference": ""},
		"empty language":     map[string]any{"preferred_language": ""},
		"theme injection":    map[string]any{"theme_preference": "<script>"},
		"language injection": map[string]any{"preferred_language": "pt'><script>"},
	} {
		t.Run(name, func(t *testing.T) {
			rec := doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf, payload, nil)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d (body: %s)", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			body := rec.Body.String()
			if strings.Contains(body, "script") {
				t.Errorf("error response reflects client input: %s", body)
			}
		})
	}
	// The defaults were never modified by the rejected requests.
	userID := onlyUserID(t, rig)
	var theme, language string
	if err := rig.db.QueryRow(`SELECT theme_preference, preferred_language FROM users WHERE id = ?`, userID).
		Scan(&theme, &language); err != nil {
		t.Fatalf("query preferences: %v", err)
	}
	if theme != "system" || language != "en" {
		t.Errorf("preferences = (%q, %q), want the untouched defaults (system, en)", theme, language)
	}
}

func TestAccountUpdatePreferencesRequiresCSRF(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig)

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/account",
		strings.NewReader(`{"theme_preference":"dark"}`))
	req.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("PATCH preferences without CSRF = %d, want %d", rec.Code, http.StatusForbidden)
	}
}
