package auth

import (
	"strings"
	"testing"
)

func TestNewCodeVerifier(t *testing.T) {
	verifier, err := NewCodeVerifier()
	if err != nil {
		t.Fatalf("NewCodeVerifier() returned error: %v", err)
	}
	if err := ValidateCodeVerifier(verifier); err != nil {
		t.Errorf("ValidateCodeVerifier(generated) = %v, want nil", err)
	}
	if len(verifier) != 43 {
		t.Errorf("verifier length = %d, want 43 (32 bytes base64url)", len(verifier))
	}
	// Two verifiers must never collide.
	other, err := NewCodeVerifier()
	if err != nil {
		t.Fatalf("NewCodeVerifier() returned error: %v", err)
	}
	if verifier == other {
		t.Errorf("two verifiers are identical")
	}
}

func TestCodeChallengeS256RFCVector(t *testing.T) {
	// RFC 7636 Appendix B test vector.
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := CodeChallengeS256(verifier); got != want {
		t.Errorf("CodeChallengeS256() = %q, want %q", got, want)
	}
}

func TestValidateCodeVerifier(t *testing.T) {
	if err := ValidateCodeVerifier(strings.Repeat("a", 43)); err != nil {
		t.Errorf("ValidateCodeVerifier(43 chars) = %v, want nil", err)
	}
	if err := ValidateCodeVerifier(strings.Repeat("a", 128)); err != nil {
		t.Errorf("ValidateCodeVerifier(128 chars) = %v, want nil", err)
	}
	for _, invalid := range []string{
		strings.Repeat("a", 42),  // too short
		strings.Repeat("a", 129), // too long
		"has space in it_______________________________________",
		"has=equals-sign_______________________________",
		"has*asterisk_______________________________",
	} {
		if err := ValidateCodeVerifier(invalid); err == nil {
			t.Errorf("ValidateCodeVerifier(%q) = nil, want error", invalid)
		}
	}
}
