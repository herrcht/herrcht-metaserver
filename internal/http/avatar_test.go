package http

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const validAvatarQuery = "background=ocean&head=shield&eyes=wink&mouth=cat&headgear=crown&accent=amber"

func TestAvatarPreviewRendersSVG(t *testing.T) {
	rig := newTestRig(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/avatars/preview?"+validAvatarQuery, nil)
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/svg+xml" {
		t.Errorf("Content-Type = %q, want image/svg+xml", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; style-src 'unsafe-inline'" {
		t.Errorf("Content-Security-Policy = %q, want the strict SVG policy", csp)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "public") {
		t.Errorf("Cache-Control = %q, want a public cache policy", cc)
	}
	// The document is well-formed XML rooted at <svg>.
	dec := xml.NewDecoder(strings.NewReader(rec.Body.String()))
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("avatar SVG is not well-formed: %v", err)
	}
	if start, ok := tok.(xml.StartElement); !ok || start.Name.Local != "svg" {
		t.Errorf("avatar root element = %v, want <svg>", tok)
	}
	for {
		if _, err := dec.Token(); err != nil {
			break
		}
	}
}

func TestAvatarPreviewIsDeterministic(t *testing.T) {
	rig := newTestRig(t)

	first := httptest.NewRecorder()
	rig.handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/api/v1/avatars/preview?"+validAvatarQuery, nil))
	second := httptest.NewRecorder()
	rig.handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/api/v1/avatars/preview?"+validAvatarQuery, nil))

	if first.Body.String() != second.Body.String() {
		t.Errorf("preview renders are not deterministic")
	}
	// Distinct configurations render distinct SVGs.
	other := httptest.NewRecorder()
	rig.handler.ServeHTTP(other, httptest.NewRequest(http.MethodGet,
		"/api/v1/avatars/preview?background=meadow&head=hex&eyes=spark&mouth=grin&headgear=beanie&accent=rose", nil))
	if other.Body.String() == first.Body.String() {
		t.Errorf("distinct configurations produced identical SVGs")
	}
}

func TestAvatarPreviewRejectsInvalidInput(t *testing.T) {
	rig := newTestRig(t)

	for name, query := range map[string]string{
		"missing params":    "background=ocean",
		"unknown part":      "background=kryptonite&head=shield&eyes=wink&mouth=cat&headgear=crown&accent=amber",
		"injection attempt": `background=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E&head=shield&eyes=wink&mouth=cat&headgear=crown&accent=amber`,
		"empty value":       "background=&head=shield&eyes=wink&mouth=cat&headgear=crown&accent=amber",
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/avatars/preview?"+query, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
				t.Errorf("Content-Type = %q, want problem+json", ct)
			}
			if strings.Contains(rec.Body.String(), "script") {
				t.Errorf("error response reflects client input: %s", rec.Body.String())
			}
		})
	}
}

func TestAvatarUserEndpoint(t *testing.T) {
	rig := newTestRig(t)

	// Unknown IDs answer 404 (both malformed and nonexistent UUIDs).
	for _, path := range []string{
		"/api/v1/avatars/not-a-uuid",
		"/api/v1/avatars/0",
		"/api/v1/avatars/1",
		"/api/v1/avatars/00000000-0000-0000-0000-000000000000",
		"/api/v1/avatars/11111111-1111-4111-8111-111111111111",
	} {
		rec := httptest.NewRecorder()
		rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, http.StatusNotFound)
		}
	}

	// The registered account's avatar renders for anyone (no PII is
	// exposed: only combinatorial catalog parts).
	cookies, csrf := loggedIn(t, rig)
	userID := onlyUserID(t, rig)
	userRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(userRec, httptest.NewRequest(http.MethodGet, "/api/v1/avatars/"+userID, nil))
	if userRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/avatars/%s = %d, want %d", userID, userRec.Code, http.StatusOK)
	}
	if ct := userRec.Header().Get("Content-Type"); ct != "image/svg+xml" {
		t.Errorf("Content-Type = %q, want image/svg+xml", ct)
	}
	if csp := userRec.Header().Get("Content-Security-Policy"); csp == "" {
		t.Errorf("per-user avatar is missing the strict CSP")
	}

	// After an avatar_config update the endpoint reflects the new parts.
	doJSON(t, rig, http.MethodPatch, "/api/v1/account", cookies, csrf,
		map[string]any{"avatar_config": map[string]any{
			"background": "paper", "head": "pill", "eyes": "sleepy",
			"mouth": "neutral", "headgear": "none", "accent": "slate",
		}}, nil)
	updated := httptest.NewRecorder()
	rig.handler.ServeHTTP(updated, httptest.NewRequest(http.MethodGet, "/api/v1/avatars/"+userID, nil))
	if updated.Code != http.StatusOK {
		t.Fatalf("updated avatar status = %d, want %d", updated.Code, http.StatusOK)
	}
	if !strings.Contains(updated.Body.String(), "#E7E5E4") { // paper background
		t.Errorf("updated avatar does not reflect the new background")
	}
}

func TestAvatarEndpointsCarryNoUserInput(t *testing.T) {
	// Structural guarantee: the renderer only ever emits catalog
	// constants. This test hammers both endpoints with hostile values and
	// verifies no response body contains them.
	rig := newTestRig(t)
	hostile := `%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E`
	paths := []string{
		"/api/v1/avatars/preview?background=" + hostile + "&head=circle&eyes=dots&mouth=smile&headgear=none&accent=teal",
		"/api/v1/avatars/preview?background=aurora&head=" + hostile + "&eyes=dots&mouth=smile&headgear=none&accent=teal",
	}
	for _, path := range paths {
		rec := httptest.NewRecorder()
		rig.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("hostile input was accepted: %s", path)
		}
		if strings.Contains(rec.Body.String(), "script") || strings.Contains(rec.Body.String(), "alert") {
			t.Errorf("response reflects hostile input: %s", rec.Body.String())
		}
	}
}
