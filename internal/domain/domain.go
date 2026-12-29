// Package domain contains the core entities of the herrcht metaserver and
// the validation rules for the public Schema v2 contract.
package domain

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Authentication providers supported by the metaserver OIDC flow.
const (
	ProviderGoogle  = "google"
	ProviderDiscord = "discord"
)

// Repository sentinel errors shared between the storage layer (which
// returns them) and the auth/http layers (which classify them). They live
// in domain so no layer needs to import another for error classification.
var (
	// ErrUserNotFound indicates no user matches the given internal ID.
	ErrUserNotFound = errors.New("domain: user not found")
	// ErrIdentityNotFound indicates the user holds no identity for the
	// requested provider.
	ErrIdentityNotFound = errors.New("domain: identity not found")
	// ErrLastIdentity indicates the account's only remaining provider
	// identity cannot be removed (accounts must never be orphaned).
	ErrLastIdentity = errors.New("domain: cannot remove the last linked identity")
	// ErrConflict indicates a UNIQUE constraint violation (an external
	// identity is already linked, or the account already links the
	// provider).
	ErrConflict = errors.New("domain: unique constraint conflict")
	// ErrTokenInvalid indicates an unknown, revoked, or expired refresh
	// token.
	ErrTokenInvalid = errors.New("domain: refresh token invalid")
	// ErrInvalidTheme indicates a theme preference outside the fixed
	// light/dark/system catalog.
	ErrInvalidTheme = errors.New("domain: invalid theme preference")
	// ErrInvalidLanguage indicates a language without a registered i18n
	// catalog.
	ErrInvalidLanguage = errors.New("domain: invalid language")
	// ErrRoleNotFound indicates no role matches the given ID or code.
	ErrRoleNotFound = errors.New("domain: role not found")
	// ErrRoleCodeExists indicates a role code is already taken.
	ErrRoleCodeExists = errors.New("domain: role code already exists")
	// ErrSystemRole indicates a built-in role that cannot be deleted or
	// have its code renamed.
	ErrSystemRole = errors.New("domain: system role is protected")
	// ErrAdminRoleImmutable indicates an attempt to rename, modify, or
	// delete the built-in ADMIN role. It is strictly immutable.
	ErrAdminRoleImmutable = errors.New("domain: the ADMIN role is immutable")
	// ErrRoleInUse indicates a role is still assigned to users and cannot
	// be deleted.
	ErrRoleInUse = errors.New("domain: role is still assigned")
	// ErrUnknownPermission indicates a permission code outside the fixed
	// catalog.
	ErrUnknownPermission = errors.New("domain: unknown permission")
	// ErrLastAdmin indicates removing the ADMIN role from the last
	// remaining admin user (anti-lockout).
	ErrLastAdmin = errors.New("domain: cannot remove the last admin")
)

// Supported UI theme modes. The set is fixed (enforced by the database
// CHECK constraint), unlike languages which are extensible.
const (
	ThemeLight  = "light"
	ThemeDark   = "dark"
	ThemeSystem = "system"
)

// DefaultThemePreference and DefaultLanguage are the preference values
// assigned to new accounts and backfilled onto legacy rows.
const (
	DefaultThemePreference = ThemeSystem
	DefaultLanguage        = "en"
)

// ValidateThemePreference checks a theme preference against the fixed
// light/dark/system catalog. The offending value is deliberately not
// echoed: preferences are caller-controlled input.
func ValidateThemePreference(theme string) error {
	switch theme {
	case ThemeLight, ThemeDark, ThemeSystem:
		return nil
	default:
		return ErrInvalidTheme
	}
}

// NewUserID generates a new canonical lowercase UUIDv4 internal account
// identifier.
func NewUserID() string {
	return uuid.NewString()
}

// IsValidUserID reports whether id is a canonical lowercase UUIDv4 string.
// Account IDs are exposed in URLs and API payloads, so non-canonical UUID
// spellings (uppercase, braces, URN prefixes) are rejected.
func IsValidUserID(id string) bool {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return false
	}
	return parsed.Version() == 4 && parsed.Variant() == uuid.RFC4122 && parsed.String() == id
}

// User is an internal account scoped strictly to the catalog. It holds no
// authority over any game server account. External provider identities are
// linked through UserIdentity rows; the account itself stores no emails,
// provider tokens, or admin flags. AvatarConfig holds the JSON-encoded
// combinatorial avatar parts (strictly validated against the avatar
// catalog — never an external URL or upload).
type User struct {
	ID                string
	DisplayName       string
	AvatarConfig      string
	ThemePreference   string
	PreferredLanguage string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// UserProfile is the full editable profile of an account. It is applied
// as a single UPDATE so profile changes stay atomic.
type UserProfile struct {
	DisplayName       string
	AvatarConfig      string
	ThemePreference   string
	PreferredLanguage string
}

// UserIdentity links one external provider identity (Google or Discord) to
// an internal account. UNIQUE(provider, provider_user_id) guarantees an
// external identity belongs to at most one account; UNIQUE(user_id,
// provider) guarantees at most one link per provider per account.
type UserIdentity struct {
	ID             int64
	UserID         string
	Provider       string
	ProviderUserID string
	CreatedAt      time.Time
}

// Permission is one explicitly enumerated privileged action (e.g.
// ROLE_VIEW, SERVER_SET_OFFICIAL). Every privileged action in the service
// is represented by a permission code.
type Permission struct {
	Code        string    `json:"code"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// Role is a named collection of permissions. System roles (USER,
// MODERATOR, ADMIN) are protected from deletion and code renames.
type Role struct {
	ID          int64     `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	IsSystem    bool      `json:"is_system"`
	Priority    int       `json:"priority"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RoleDetail is a role enriched with its permission codes and the number
// of users assigned to it (admin listings).
type RoleDetail struct {
	Role
	Permissions []string `json:"permissions"`
	UserCount   int      `json:"user_count"`
}

// UserRole is a global role assignment linking a user to a role.
type UserRole struct {
	UserID     string    `json:"user_id"`
	RoleID     int64     `json:"role_id"`
	RoleCode   string    `json:"role_code"`
	RoleName   string    `json:"role_name"`
	AssignedBy *string   `json:"assigned_by,omitempty"`
	AssignedAt time.Time `json:"assigned_at"`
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
	MaxNameLength        = 80
	MaxCommentLength     = 4000
	MaxTags              = 12
	MaxTagLength         = 32
	MaxDescriptionLangs  = 16
	MaxDescriptionLen    = 2000
	MaxDisplayNameLength = 40
	DefaultDisplayName   = "Explorer"
)

// displayNameRE accepts display names built from Unicode letters and digits
// (optionally preceded or followed by nothing), with spaces and the small
// punctuation set `space - _ . '`. The first character must be a letter or
// digit. Angle brackets, quotes, backslashes, control characters, and other
// markup are rejected: names are rendered into HTML and must never carry
// injectable syntax even though templates auto-escape.
var displayNameRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} \-_.']{0,39}$`)

// ValidateDisplayName normalizes and validates an account display name.
// Surrounding whitespace is trimmed; the result must be 1–40 characters
// built from the allowed character set.
func ValidateDisplayName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("domain: display name must not be empty")
	}
	if utf8.RuneCountInString(name) > MaxDisplayNameLength {
		return "", fmt.Errorf("domain: display name exceeds %d characters", MaxDisplayNameLength)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("domain: display name must not contain control characters")
		}
	}
	if !displayNameRE.MatchString(name) {
		return "", fmt.Errorf("domain: display name may only contain letters, digits, spaces, and the characters - _ . '")
	}
	return name, nil
}

// Role validation limits.
const (
	MaxRoleCodeLength        = 40
	MaxRoleNameLength        = 80
	MaxRoleDescriptionLength = 500
)

// roleCodeRE matches role codes: uppercase snake_case starting with a
// letter (e.g. USER, MODERATOR, SERVER_MOD).
var roleCodeRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,39}$`)

// ValidateRoleCode normalizes and validates a role code. The offending
// value is never echoed (caller-controlled input).
func ValidateRoleCode(code string) (string, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !roleCodeRE.MatchString(code) {
		return "", fmt.Errorf("domain: role code must be 1-%d characters of uppercase letters, digits, and underscores, starting with a letter", MaxRoleCodeLength)
	}
	return code, nil
}

// ValidateRoleName validates a human-readable role name.
func ValidateRoleName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("domain: role name must not be empty")
	}
	if utf8.RuneCountInString(name) > MaxRoleNameLength {
		return "", fmt.Errorf("domain: role name exceeds %d characters", MaxRoleNameLength)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("domain: role name must not contain control characters")
		}
	}
	return name, nil
}

// ValidateRoleDescription validates an optional role description.
func ValidateRoleDescription(description string) (string, error) {
	description = strings.TrimSpace(description)
	if utf8.RuneCountInString(description) > MaxRoleDescriptionLength {
		return "", fmt.Errorf("domain: role description exceeds %d characters", MaxRoleDescriptionLength)
	}
	for _, r := range description {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("domain: role description must not contain control characters")
		}
	}
	return description, nil
}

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
