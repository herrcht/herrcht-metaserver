// Package domain contains the core entities of the herrcht metaserver and
// the validation rules for the public Schema v2 contract.
package domain

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Authentication providers supported by the metaserver OIDC flow.
const (
	ProviderGoogle  = "google"
	ProviderDiscord = "discord"
)

// User is an OIDC-authenticated account scoped strictly to the catalog.
// It holds no authority over any game server account. Authentication is
// stateless: no sessions or provider tokens are persisted, and the profile
// is limited to the minimal fields needed to label catalog content.
type User struct {
	ID             int64
	Provider       string
	ProviderUserID string
	DisplayName    string
	AvatarURL      string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// Server is a catalog entry discovered and listed by the metaserver.
type Server struct {
	ID           string
	OwnerID      string
	Name         string
	BaseURL      string
	Region       string
	Languages    []string
	Descriptions map[string]string
	Tags         []string
	Official     bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Vote is a user's UP/DOWN rating for a server.
type Vote struct {
	ServerID  string
	UserID    string
	Value     int // +1 (UP) or -1 (DOWN)
	UpdatedAt time.Time
}

// Comment is a community comment attached to a server. DeletedAt is set for
// soft-deleted (moderated) comments.
type Comment struct {
	ID        string
	ServerID  string
	UserID    string
	Body      string
	DeletedAt *time.Time
	CreatedAt time.Time
}

// Validation limits shared across entities.
const (
	MaxNameLength       = 80
	MaxCommentLength    = 4000
	MaxTags             = 12
	MaxTagLength        = 32
	MaxDescriptionLangs = 16
	MaxDescriptionLen   = 2000
)

// schemaV2LangRE matches the BCP-47 style language codes used as keys in the
// Schema v2 `descriptions` map (e.g. "en", "pt-BR", "zh-Hans").
var schemaV2LangRE = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)

// canonicalTagRE is the canonical tag slug format for Schema v2.
var canonicalTagRE = regexp.MustCompile(`^[a-z0-9]+(?:[-_.][a-z0-9]+)*$`)

// ValidateProvider checks that the OIDC provider is supported.
func ValidateProvider(provider string) error {
	switch provider {
	case ProviderGoogle, ProviderDiscord:
		return nil
	default:
		return fmt.Errorf("domain: unsupported provider %q (want %q or %q)",
			provider, ProviderGoogle, ProviderDiscord)
	}
}

// ValidateReturnTo sanitizes the `return_to` query parameter used after
// authentication. Only relative internal paths are accepted to prevent open
// redirects; an empty value defaults to "/". Absolute URLs, protocol-relative
// URLs ("//host"), backslash tricks, dot segments, and control characters are
// rejected.
func ValidateReturnTo(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", nil
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("domain: return_to must be a relative path starting with \"/\"")
	}
	// "//host" is protocol-relative and "\host" is normalized to "//host" by
	// browsers; both escape the origin.
	if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "", fmt.Errorf("domain: return_to must not be protocol-relative")
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("domain: return_to must not contain backslashes")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("domain: return_to must not contain control characters")
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("domain: return_to must not contain \"..\" segments")
		}
	}
	return raw, nil
}

// ValidateVoteValue ensures a vote is one of the two allowed values.
func ValidateVoteValue(value int) error {
	if value != 1 && value != -1 {
		return fmt.Errorf("domain: vote value must be 1 or -1 (got %d)", value)
	}
	return nil
}

// NormalizeTags lowercases, trims, deduplicates, and validates a list of
// tags against the canonical Schema v2 tag format.
func NormalizeTags(tags []string) ([]string, error) {
	if len(tags) > MaxTags {
		return nil, fmt.Errorf("domain: at most %d tags allowed (got %d)", MaxTags, len(tags))
	}
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" {
			continue
		}
		if len(tag) > MaxTagLength {
			return nil, fmt.Errorf("domain: tag %q exceeds %d characters", tag, MaxTagLength)
		}
		if !canonicalTagRE.MatchString(tag) {
			return nil, fmt.Errorf("domain: tag %q is not canonical (letters, digits, and single -_. separators)", tag)
		}
		if _, dup := seen[tag]; dup {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
	}
	return out, nil
}

// ValidateLanguages checks the declared language list for a server.
func ValidateLanguages(langs []string) error {
	if len(langs) == 0 {
		return fmt.Errorf("domain: at least one language is required")
	}
	if len(langs) > MaxDescriptionLangs {
		return fmt.Errorf("domain: at most %d languages allowed (got %d)", MaxDescriptionLangs, len(langs))
	}
	seen := make(map[string]struct{}, len(langs))
	for _, lang := range langs {
		lang = strings.TrimSpace(lang)
		if !schemaV2LangRE.MatchString(lang) {
			return fmt.Errorf("domain: invalid language code %q", lang)
		}
		if _, dup := seen[lang]; dup {
			return fmt.Errorf("domain: duplicate language code %q", lang)
		}
		seen[lang] = struct{}{}
	}
	return nil
}

// ValidateDescriptions checks the multilingual Schema v2 `descriptions` map:
// keys must be canonical language codes and values non-empty and bounded.
func ValidateDescriptions(descriptions map[string]string) error {
	if len(descriptions) == 0 {
		return fmt.Errorf("domain: at least one description is required")
	}
	if len(descriptions) > MaxDescriptionLangs {
		return fmt.Errorf("domain: at most %d description locales allowed (got %d)", MaxDescriptionLangs, len(descriptions))
	}
	for lang, desc := range descriptions {
		if !schemaV2LangRE.MatchString(lang) {
			return fmt.Errorf("domain: invalid description language code %q", lang)
		}
		if strings.TrimSpace(desc) == "" {
			return fmt.Errorf("domain: description for %q must not be empty", lang)
		}
		if len(desc) > MaxDescriptionLen {
			return fmt.Errorf("domain: description for %q exceeds %d characters", lang, MaxDescriptionLen)
		}
	}
	return nil
}

// ValidateName checks a server display name.
func ValidateName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("domain: server name must not be empty")
	}
	if len(name) > MaxNameLength {
		return fmt.Errorf("domain: server name exceeds %d characters", MaxNameLength)
	}
	return nil
}

// ValidateBaseURL validates a user-submitted server base URL. In production
// (allowLocal=false) HTTPS is mandatory and loopback/private hosts are
// rejected; in local development plain HTTP to loopback hosts is allowed.
func ValidateBaseURL(raw string, allowLocal bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("domain: base URL must not be empty")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fmt.Errorf("domain: base URL %q is not a valid absolute URL", raw)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !allowLocal {
			return fmt.Errorf("domain: base URL must use https in production")
		}
	default:
		return fmt.Errorf("domain: base URL scheme must be http or https (got %q)", parsed.Scheme)
	}

	host := parsed.Hostname()
	switch {
	case isLoopbackHost(host):
		// Loopback and localhost are only acceptable for local development.
		if !allowLocal {
			return fmt.Errorf("domain: base URL must not point to a loopback address in production")
		}
		return nil
	case isPrivateHost(host):
		// Private LAN, link-local, and unspecified ranges are always rejected.
		return fmt.Errorf("domain: base URL must not point to a private address range")
	}
	// Public host reached here with an allowed scheme (https always,
	// http only in local development, handled above).
	return nil
}

// isLoopbackHost reports whether the hostname is a loopback address.
func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// isPrivateHost reports whether the hostname is a private, link-local, or
// otherwise non-public address (excluding plain loopback, handled by
// isLoopbackHost).
func isPrivateHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if strings.HasSuffix(host, ".local") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified()
	}
	return false
}
