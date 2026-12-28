package domain

import (
	"strings"
	"testing"
)

func TestValidateProvider(t *testing.T) {
	for _, p := range []string{ProviderGoogle, ProviderDiscord} {
		if err := ValidateProvider(p); err != nil {
			t.Errorf("ValidateProvider(%q) = %v, want nil", p, err)
		}
	}
	for _, p := range []string{"", "github", "Google"} {
		if err := ValidateProvider(p); err == nil {
			t.Errorf("ValidateProvider(%q) = nil, want error", p)
		}
	}
}

func TestValidateVoteValue(t *testing.T) {
	if err := ValidateVoteValue(1); err != nil {
		t.Errorf("ValidateVoteValue(1) = %v, want nil", err)
	}
	if err := ValidateVoteValue(-1); err != nil {
		t.Errorf("ValidateVoteValue(-1) = %v, want nil", err)
	}
	for _, v := range []int{0, 2, -2, 100} {
		if err := ValidateVoteValue(v); err == nil {
			t.Errorf("ValidateVoteValue(%d) = nil, want error", v)
		}
	}
}

func TestNormalizeTags(t *testing.T) {
	got, err := NormalizeTags([]string{" PVP ", "pvp", "Hardcore", "role-play", "minigames_2"})
	if err != nil {
		t.Fatalf("NormalizeTags() returned error: %v", err)
	}
	want := []string{"pvp", "hardcore", "role-play", "minigames_2"}
	if len(got) != len(want) {
		t.Fatalf("NormalizeTags() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("NormalizeTags()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestNormalizeTagsRejectsInvalid(t *testing.T) {
	tests := []struct {
		name string
		tags []string
	}{
		{"too many", []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m"}},
		{"invalid characters", []string{"pvp server!"}},
		{"leading separator", []string{"-pvp"}},
		{"too long", []string{strings.Repeat("a", MaxTagLength+1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NormalizeTags(tt.tags); err == nil {
				t.Errorf("NormalizeTags(%v) = nil, want error", tt.tags)
			}
		})
	}
}

func TestValidateDescriptions(t *testing.T) {
	valid := map[string]string{"en": "A great server", "pt-BR": "Um ótimo servidor"}
	if err := ValidateDescriptions(valid); err != nil {
		t.Errorf("ValidateDescriptions() = %v, want nil", err)
	}
	invalid := map[string]string{
		"english":  "not a language code",
		"":         "empty key",
		"en":       "",
		"de":       strings.Repeat("x", MaxDescriptionLen+1),
		"zh-Hansx": strings.Repeat("x", 10),
	}
	if err := ValidateDescriptions(invalid); err == nil {
		t.Errorf("ValidateDescriptions(%v) = nil, want error", invalid)
	}
	if err := ValidateDescriptions(nil); err == nil {
		t.Errorf("ValidateDescriptions(nil) = nil, want error")
	}
}

func TestValidateLanguages(t *testing.T) {
	if err := ValidateLanguages([]string{"en", "pt-BR"}); err != nil {
		t.Errorf("ValidateLanguages() = %v, want nil", err)
	}
	if err := ValidateLanguages(nil); err == nil {
		t.Errorf("ValidateLanguages(nil) = nil, want error")
	}
	if err := ValidateLanguages([]string{"en", "en"}); err == nil {
		t.Errorf("ValidateLanguages(duplicates) = nil, want error")
	}
	if err := ValidateLanguages([]string{"english"}); err == nil {
		t.Errorf("ValidateLanguages(invalid code) = nil, want error")
	}
}

func TestValidateName(t *testing.T) {
	if err := ValidateName(" Herrcht PvP "); err != nil {
		t.Errorf("ValidateName() = %v, want nil", err)
	}
	if err := ValidateName("   "); err == nil {
		t.Errorf("ValidateName(blank) = nil, want error")
	}
	if err := ValidateName(strings.Repeat("x", MaxNameLength+1)); err == nil {
		t.Errorf("ValidateName(too long) = nil, want error")
	}
}

func TestValidateBaseURL(t *testing.T) {
	// Production rules: https only, no private hosts.
	if err := ValidateBaseURL("https://play.example.com:25565", false); err != nil {
		t.Errorf("ValidateBaseURL(public https) = %v, want nil", err)
	}
	for _, raw := range []string{
		"http://play.example.com",
		"https://localhost:8080",
		"https://127.0.0.1:8080",
		"https://192.168.1.10",
		"https://10.0.0.5",
		"https://172.16.0.1",
		"ftp://example.com",
		"not-a-url",
		"",
	} {
		if err := ValidateBaseURL(raw, false); err == nil {
			t.Errorf("ValidateBaseURL(%q, production) = nil, want error", raw)
		}
	}
	// Local development rules allow plain http to loopback.
	if err := ValidateBaseURL("http://localhost:25565", true); err != nil {
		t.Errorf("ValidateBaseURL(local http) = %v, want nil", err)
	}
	if err := ValidateBaseURL("http://127.0.0.1:25565", true); err != nil {
		t.Errorf("ValidateBaseURL(local loopback) = %v, want nil", err)
	}
	// Even in development, private LAN addresses are rejected.
	if err := ValidateBaseURL("http://192.168.1.10:25565", true); err == nil {
		t.Errorf("ValidateBaseURL(private LAN, development) = nil, want error")
	}
}

func TestValidateReturnTo(t *testing.T) {
	// Empty defaults to the site root.
	for _, in := range []string{"", "   "} {
		got, err := ValidateReturnTo(in)
		if err != nil || got != "/" {
			t.Errorf("ValidateReturnTo(%q) = %q, %v; want \"/\", nil", in, got, err)
		}
	}
	// Relative internal paths are accepted verbatim.
	for _, in := range []string{"/", "/servers", "/servers?page=2", "/servers/42#comments", "/a/b/c"} {
		got, err := ValidateReturnTo(in)
		if err != nil || got != in {
			t.Errorf("ValidateReturnTo(%q) = %q, %v; want it unchanged", in, got, err)
		}
	}
	// Open-redirect and trick attempts are rejected.
	for _, in := range []string{
		"https://evil.example.com",
		"http://evil.example.com",
		"//evil.example.com",
		"/\\evil.example.com",
		"\\/evil.example.com",
		"javascript:alert(1)",
		"servers",
		"/../escape",
		"/a/../../escape",
		"/path\nwith-control",
		"/path\twith-tab",
		"/back\\slash",
	} {
		if got, err := ValidateReturnTo(in); err == nil {
			t.Errorf("ValidateReturnTo(%q) = %q, nil; want rejection", in, got)
		}
	}
}

func TestValidateDisplayName(t *testing.T) {
	// Valid names are trimmed and accepted verbatim.
	for _, in := range []string{"Ada", "Ada Lovelace", "Ada-1", "Ada_L", "Ada.L", "O'Brien", "Ádâ Löveláce", "3Der", "a"} {
		got, err := ValidateDisplayName(in)
		if err != nil || got != in {
			t.Errorf("ValidateDisplayName(%q) = (%q, %v); want it unchanged", in, got, err)
		}
	}
	// Surrounding whitespace is trimmed.
	if got, err := ValidateDisplayName("  Ada  "); err != nil || got != "Ada" {
		t.Errorf("ValidateDisplayName(padded) = (%q, %v); want \"Ada\"", got, err)
	}
	// Empty, overlong, and injectable names are rejected.
	for _, in := range []string{
		"",
		"   ",
		strings.Repeat("x", MaxDisplayNameLength+1),
		"<script>alert(1)</script>",
		"Ada \"quoted\"",
		`Ada "x"`,
		`Ada 'a"b`,
		"Ada\\Last",
		"Ada;DROP",
		"Ada\nLovelace",
		"Ada\tLovelace",
		"-Ada",
		".Ada",
		"'Ada",
		"  -Ada  ",
	} {
		if got, err := ValidateDisplayName(in); err == nil {
			t.Errorf("ValidateDisplayName(%q) = (%q, nil); want rejection", in, got)
		}
	}
	// Exactly at the limit is accepted.
	if _, err := ValidateDisplayName(strings.Repeat("x", MaxDisplayNameLength)); err != nil {
		t.Errorf("ValidateDisplayName(%d chars) = %v; want nil", MaxDisplayNameLength, err)
	}
}

func TestValidateRoleCode(t *testing.T) {
	for _, in := range []string{"USER", "MODERATOR", "SERVER_MOD", "A", "ROLE2"} {
		got, err := ValidateRoleCode(in)
		if err != nil || got != in {
			t.Errorf("ValidateRoleCode(%q) = (%q, %v); want it unchanged", in, got, err)
		}
	}
	// Lowercase codes are normalized to uppercase.
	if got, err := ValidateRoleCode(" support_lead "); err != nil || got != "SUPPORT_LEAD" {
		t.Errorf("ValidateRoleCode(padded lowercase) = (%q, %v); want SUPPORT_LEAD", got, err)
	}
	for _, in := range []string{"", "1nvalid", "bad-code", "bad code", "USER!", strings.Repeat("X", 41), "_LEADING"} {
		if got, err := ValidateRoleCode(in); err == nil {
			t.Errorf("ValidateRoleCode(%q) = (%q, nil); want rejection", in, got)
		}
	}
}

func TestValidateRoleNameAndDescription(t *testing.T) {
	if got, err := ValidateRoleName("  Server Moderators  "); err != nil || got != "Server Moderators" {
		t.Errorf("ValidateRoleName(padded) = (%q, %v); want trimmed", got, err)
	}
	for _, in := range []string{"", "   ", strings.Repeat("x", MaxRoleNameLength+1), "Bad\nName", "Bad\tName"} {
		if _, err := ValidateRoleName(in); err == nil {
			t.Errorf("ValidateRoleName(%q) = nil; want rejection", in)
		}
	}
	if got, err := ValidateRoleDescription(""); err != nil || got != "" {
		t.Errorf("ValidateRoleDescription(empty) = (%q, %v); want empty, nil", got, err)
	}
	if _, err := ValidateRoleDescription(strings.Repeat("x", MaxRoleDescriptionLength+1)); err == nil {
		t.Errorf("ValidateRoleDescription(overlong) = nil; want rejection")
	}
	if _, err := ValidateRoleDescription("Bad\rName"); err == nil {
		t.Errorf("ValidateRoleDescription(control chars) = nil; want rejection")
	}
}

func TestValidateThemePreference(t *testing.T) {
	for _, theme := range []string{ThemeLight, ThemeDark, ThemeSystem} {
		if err := ValidateThemePreference(theme); err != nil {
			t.Errorf("ValidateThemePreference(%q) = %v; want nil", theme, err)
		}
	}
	for _, theme := range []string{"", "neon", "LIGHT", "dark-mode"} {
		if err := ValidateThemePreference(theme); err == nil {
			t.Errorf("ValidateThemePreference(%q) = nil; want rejection", theme)
		}
	}
}
