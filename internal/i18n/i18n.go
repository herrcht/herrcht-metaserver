// Package i18n provides the extensible translation registry for the
// herrcht metaserver web UI. Message catalogs are embedded JSON files
// (one per language): adding a new language later only requires
// registering a new catalog file — no code changes.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
)

//go:embed catalogs/*.json
var catalogFS embed.FS

const (
	// DefaultLanguage is the fallback locale used when no preference can
	// be resolved.
	DefaultLanguage = "en"
	// CookieName carries the language preference so server-side rendering
	// produces the right HTML without a flash of the wrong locale. It is
	// deliberately not HttpOnly (the UI reads it) and not a secret.
	CookieName = "metaserver_lang"
	// ThemeCookieName carries the theme preference (light, dark, system)
	// for the same flash-free SSR purpose.
	ThemeCookieName = "metaserver_theme"
)

// catalogFile is the on-disk shape of an embedded catalog.
type catalogFile struct {
	Label    string            `json:"label"`
	Messages map[string]string `json:"messages"`
}

// Language describes a registered translation catalog.
type Language struct {
	Code  string `json:"code"`
	Label string `json:"label"`
}

var (
	registryOnce sync.Once
	registry     map[string]Language
	bundles      map[string]map[string]string
	loadErr      error
)

// load parses every embedded catalog file exactly once.
func load() {
	registryOnce.Do(func() {
		registry = make(map[string]Language)
		bundles = make(map[string]map[string]string)
		entries, err := catalogFS.ReadDir("catalogs")
		if err != nil {
			loadErr = fmt.Errorf("i18n: read catalogs: %w", err)
			return
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			code := strings.TrimSuffix(entry.Name(), ".json")
			data, err := catalogFS.ReadFile(path.Join("catalogs", entry.Name()))
			if err != nil {
				loadErr = fmt.Errorf("i18n: read catalog %q: %w", code, err)
				return
			}
			var file catalogFile
			if err := json.Unmarshal(data, &file); err != nil {
				loadErr = fmt.Errorf("i18n: parse catalog %q: %w", code, err)
				return
			}
			if file.Label == "" || len(file.Messages) == 0 {
				loadErr = fmt.Errorf("i18n: catalog %q is missing its label or messages", code)
				return
			}
			registry[code] = Language{Code: code, Label: file.Label}
			bundles[code] = file.Messages
		}
		if _, ok := registry[DefaultLanguage]; !ok {
			loadErr = fmt.Errorf("i18n: the default catalog %q is missing", DefaultLanguage)
		}
	})
}

// Available returns every registered language, sorted by code.
func Available() []Language {
	load()
	out := make([]Language, 0, len(registry))
	for _, language := range registry {
		out = append(out, language)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

// Exists reports whether the language code has a registered catalog.
func Exists(code string) bool {
	load()
	_, ok := registry[code]
	return ok
}

// Normalize trims and lowercases a language candidate and reports whether
// it is registered. It returns the canonical code or the empty string.
func Normalize(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	if Exists(code) {
		return code
	}
	return ""
}

// ParseAcceptLanguage parses an HTTP Accept-Language header and returns
// the best matching registered language code, or the empty string when
// nothing registered matches. Quality values are honoured and language
// ranges fall back to their primary subtag (pt-BR matches the pt
// catalog).
func ParseAcceptLanguage(header string) string {
	type candidate struct {
		tag string
		q   float64
	}
	var candidates []candidate
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag, params, _ := strings.Cut(part, ";")
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || tag == "*" {
			continue
		}
		q := 1.0
		for _, param := range strings.Split(params, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || strings.TrimSpace(name) != "q" {
				continue
			}
			if parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil {
				q = parsed
			}
		}
		if q <= 0 {
			continue
		}
		candidates = append(candidates, candidate{tag: tag, q: q})
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].q > candidates[j].q })
	for _, c := range candidates {
		if code := Normalize(c.tag); code != "" {
			return code
		}
		if primary, _, ok := strings.Cut(c.tag, "-"); ok {
			if code := Normalize(primary); code != "" {
				return code
			}
		}
	}
	return ""
}

// Resolve applies the preference order for a request: the explicit value
// (the authenticated user's database preference) wins, then the
// preference cookie or query parameter, then the Accept-Language header,
// and finally the default language. Every candidate is validated against
// the registry; unregistered values are ignored.
func Resolve(explicit, cookie, acceptLanguage string) string {
	for _, candidate := range []string{explicit, cookie} {
		if code := Normalize(candidate); code != "" {
			return code
		}
	}
	if code := ParseAcceptLanguage(acceptLanguage); code != "" {
		return code
	}
	return DefaultLanguage
}

// Bundle translates message keys for one language. Missing keys fall back
// to the default catalog and finally to the key itself, so a partially
// translated catalog degrades gracefully.
type Bundle struct {
	lang     string
	messages map[string]string
	fallback map[string]string
}

// New returns a bundle for the given language. Unregistered or empty
// languages fall back to the default catalog.
func New(lang string) *Bundle {
	load()
	if !Exists(lang) {
		lang = DefaultLanguage
	}
	return &Bundle{
		lang:     lang,
		messages: bundles[lang],
		fallback: bundles[DefaultLanguage],
	}
}

// Lang returns the effective language code of the bundle.
func (b *Bundle) Lang() string { return b.lang }

// T translates a key. Unknown keys resolve to the key itself (after the
// default-catalog fallback), which keeps templates debuggable.
func (b *Bundle) T(key string) string {
	if msg, ok := b.messages[key]; ok && msg != "" {
		return msg
	}
	if b.lang != DefaultLanguage {
		if msg, ok := b.fallback[key]; ok && msg != "" {
			return msg
		}
	}
	return key
}

// Keys returns every message key in the bundle, sorted. It exists for
// catalog completeness tests and tooling.
func (b *Bundle) Keys() []string {
	keys := make([]string, 0, len(b.messages))
	for key := range b.messages {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// HeaderValue builds an Accept-Language header advertising the
// registered languages (used by tests and tooling).
func HeaderValue() string {
	languages := Available()
	parts := make([]string, 0, len(languages))
	for i, language := range languages {
		if i == 0 {
			parts = append(parts, language.Code)
			continue
		}
		parts = append(parts, language.Code+";q=0.9")
	}
	return strings.Join(parts, ", ")
}

// CookieValue validates a preference cookie value for the given kind
// ("lang" or "theme"), returning the sanitized value or "".
func CookieValue(kind, value string) string {
	switch kind {
	case "lang":
		return Normalize(value)
	case "theme":
		switch value {
		case "light", "dark", "system":
			return value
		default:
			return ""
		}
	default:
		return ""
	}
}

// SetPreferenceCookie builds the Set-Cookie for a non-secret preference
// cookie used by server-side rendering.
func SetPreferenceCookie(name, value string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   365 * 24 * 60 * 60,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}
