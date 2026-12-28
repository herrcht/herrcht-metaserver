package i18n

import (
	"maps"
	"slices"
	"testing"
)

func TestAvailableContainsDefaultAndPortuguese(t *testing.T) {
	available := Available()
	codes := make([]string, 0, len(available))
	for _, language := range available {
		codes = append(codes, language.Code)
		if language.Label == "" {
			t.Errorf("language %q has no label", language.Code)
		}
	}
	if !slices.Contains(codes, DefaultLanguage) {
		t.Errorf("Available() = %v, want it to include the default %q", codes, DefaultLanguage)
	}
	if !Exists("pt") {
		t.Errorf("Exists(pt) = false, want the Portuguese catalog to be registered")
	}
	// Sorted by code.
	if !slices.IsSorted(codes) {
		t.Errorf("Available() is not sorted: %v", codes)
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize(" PT "); got != "pt" {
		t.Errorf("Normalize(\" PT \") = %q, want pt", got)
	}
	if got := Normalize("fr"); got != "" {
		t.Errorf("Normalize(fr) = %q, want empty (unregistered)", got)
	}
	if got := Normalize(""); got != "" {
		t.Errorf("Normalize(\"\") = %q, want empty", got)
	}
}

func TestParseAcceptLanguage(t *testing.T) {
	tests := []struct {
		header string
		want   string
	}{
		{"pt-BR,pt;q=0.9,en;q=0.8", "pt"},
		{"en-US,en;q=0.9", "en"},
		{"de,fr;q=0.9", ""},          // nothing registered
		{"", ""},                     // empty header
		{"*", ""},                    // wildcard is not a match
		{"pt;q=0,en;q=0.5", "en"},    // q=0 candidates are skipped
		{"fr-CA,pt-PT", "pt"},        // region subtags fall back
		{"es;q=0.2, pt;q=0.8", "pt"}, // whitespace and quality order
	}
	for _, tt := range tests {
		if got := ParseAcceptLanguage(tt.header); got != tt.want {
			t.Errorf("ParseAcceptLanguage(%q) = %q, want %q", tt.header, got, tt.want)
		}
	}
}

func TestResolveOrder(t *testing.T) {
	// Explicit (database) preference wins over everything.
	if got := Resolve("pt", "en", "en-US"); got != "pt" {
		t.Errorf("Resolve(explicit) = %q, want pt", got)
	}
	// An unregistered explicit value is ignored.
	if got := Resolve("fr", "pt", "en"); got != "pt" {
		t.Errorf("Resolve(unregistered explicit) = %q, want pt from the cookie", got)
	}
	// The cookie beats the Accept-Language header.
	if got := Resolve("", "pt", "en-US"); got != "pt" {
		t.Errorf("Resolve(cookie) = %q, want pt", got)
	}
	// The header is used when no cookie exists.
	if got := Resolve("", "", "pt-BR,pt;q=0.9"); got != "pt" {
		t.Errorf("Resolve(header) = %q, want pt", got)
	}
	// Nothing resolvable falls back to the default.
	if got := Resolve("", "", "de,fr"); got != DefaultLanguage {
		t.Errorf("Resolve(nothing) = %q, want %q", got, DefaultLanguage)
	}
	if got := Resolve("", "", ""); got != DefaultLanguage {
		t.Errorf("Resolve(empty) = %q, want %q", got, DefaultLanguage)
	}
}

func TestBundleTranslationAndFallback(t *testing.T) {
	pt := New("pt")
	if pt.Lang() != "pt" {
		t.Errorf("Lang() = %q, want pt", pt.Lang())
	}
	if got := pt.T("common.log_out"); got != "Sair" {
		t.Errorf("pt T(common.log_out) = %q, want \"Sair\"", got)
	}
	if got := pt.T("account.save_avatar"); got != "Salvar avatar" {
		t.Errorf("pt T(account.save_avatar) = %q", got)
	}
	// Unknown keys resolve to the key itself.
	if got := pt.T("does.not.exist"); got != "does.not.exist" {
		t.Errorf("T(unknown) = %q, want the key itself", got)
	}
	// Unregistered languages fall back to the default catalog.
	fallback := New("fr")
	if fallback.Lang() != DefaultLanguage {
		t.Errorf("New(fr).Lang() = %q, want %q", fallback.Lang(), DefaultLanguage)
	}
	if got := fallback.T("common.log_out"); got != "Log out" {
		t.Errorf("fallback T(common.log_out) = %q, want \"Log out\"", got)
	}
	en := New(DefaultLanguage)
	if got := en.T("common.log_out"); got != "Log out" {
		t.Errorf("en T(common.log_out) = %q, want \"Log out\"", got)
	}
}

func TestCatalogCompleteness(t *testing.T) {
	// Every catalog must carry exactly the default catalog's keys: a
	// missing translation degrades to English at runtime, and an extra key
	// would be dead weight, so both directions are checked.
	defaultKeys := slices.Sorted(maps.Keys(New(DefaultLanguage).messages))
	for _, language := range Available() {
		bundle := New(language.Code)
		keys := slices.Sorted(maps.Keys(bundle.messages))
		if len(keys) != len(defaultKeys) {
			t.Errorf("catalog %q has %d keys, want %d", language.Code, len(keys), len(defaultKeys))
			continue
		}
		for i := range keys {
			if keys[i] != defaultKeys[i] {
				t.Errorf("catalog %q key mismatch at %d: %q vs %q", language.Code, i, keys[i], defaultKeys[i])
				break
			}
		}
		// No empty translations.
		for key, msg := range bundle.messages {
			if msg == "" {
				t.Errorf("catalog %q has an empty translation for %q", language.Code, key)
			}
		}
	}
}

func TestCookieValueValidation(t *testing.T) {
	if got := CookieValue("lang", "pt"); got != "pt" {
		t.Errorf("CookieValue(lang, pt) = %q, want pt", got)
	}
	if got := CookieValue("lang", "fr"); got != "" {
		t.Errorf("CookieValue(lang, fr) = %q, want empty", got)
	}
	if got := CookieValue("theme", "dark"); got != "dark" {
		t.Errorf("CookieValue(theme, dark) = %q, want dark", got)
	}
	if got := CookieValue("theme", "neon"); got != "" {
		t.Errorf("CookieValue(theme, neon) = %q, want empty", got)
	}
	if got := CookieValue("bogus", "x"); got != "" {
		t.Errorf("CookieValue(bogus) = %q, want empty", got)
	}
}

func TestHeaderValue(t *testing.T) {
	header := HeaderValue()
	if ParseAcceptLanguage(header) != DefaultLanguage {
		t.Errorf("HeaderValue() = %q, which does not resolve to the default", header)
	}
}
