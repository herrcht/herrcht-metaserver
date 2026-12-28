package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// PKCE (RFC 7636) helpers for the Authorization Code Flow. The S256 method
// is mandatory for both providers.

// NewCodeVerifier returns a random code verifier: 32 random bytes encoded
// as 43 base64url characters (within the RFC 7636 43–128 character range
// and the unreserved character set).
func NewCodeVerifier() (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	return token, nil
}

// CodeChallengeS256 computes the S256 code challenge for a verifier:
// BASE64URL(SHA256(verifier)) without padding.
func CodeChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ValidateCodeVerifier enforces the RFC 7636 verifier constraints.
func ValidateCodeVerifier(verifier string) error {
	if len(verifier) < 43 || len(verifier) > 128 {
		return fmt.Errorf("auth: code verifier length %d out of RFC 7636 range", len(verifier))
	}
	for _, r := range verifier {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '~':
		default:
			return fmt.Errorf("auth: code verifier contains invalid character %q", r)
		}
	}
	return nil
}
