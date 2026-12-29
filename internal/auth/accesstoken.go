package auth

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// accessTokenIssuer is the `iss` claim stamped into (and required from)
// every internal access JWT.
const accessTokenIssuer = "herrcht-metaserver"

// accessTokenSecretInfo is the HKDF context binding the JWT signing key to
// this service and purpose, preventing key-reuse with the cookie sealer.
const accessTokenSecretInfo = "herrcht-metaserver access token v1"

// ErrTokenInvalid indicates a malformed, tampered, wrongly-signed, or
// foreign-issuer access token.
var ErrTokenInvalid = errors.New("auth: invalid access token")

// ErrTokenExpired indicates a well-formed access token past its expiry.
var ErrTokenExpired = errors.New("auth: expired access token")

// AccessTokenSigner signs and verifies the internal HS256 access JWTs.
// The signing key is derived from the configured session secret via
// HKDF-SHA256, isolated from the cookie-sealing key.
type AccessTokenSigner struct {
	key []byte
}

// NewAccessTokenSigner derives the HS256 signing key from the session
// secret. The secret must not be empty.
func NewAccessTokenSigner(secret string) (*AccessTokenSigner, error) {
	if secret == "" {
		return nil, fmt.Errorf("auth: access token secret must not be empty")
	}
	master, err := hkdf.Extract(sha256.New, []byte(secret), nil)
	if err != nil {
		return nil, fmt.Errorf("auth: derive access token key: %w", err)
	}
	key, err := hkdf.Expand(sha256.New, master, accessTokenSecretInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("auth: expand access token key: %w", err)
	}
	return &AccessTokenSigner{key: key}, nil
}

// accessTokenClaims is the minimal claim set of an internal access JWT.
type accessTokenClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// Sign mints an access JWT for the internal user UUID, valid for ttl from
// now. Claims are minimal by design: iss, sub, iat, exp.
func (s *AccessTokenSigner) Sign(userID string, now time.Time, ttl time.Duration) (string, error) {
	if !domain.IsValidUserID(userID) {
		return "", fmt.Errorf("auth: invalid user ID")
	}
	claims := accessTokenClaims{
		Issuer:    accessTokenIssuer,
		Subject:   userID,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	header, err := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", fmt.Errorf("auth: encode JWT header: %w", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("auth: encode JWT claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// Verify validates an access JWT (signature, algorithm, issuer, expiry)
// and returns the internal user ID. It distinguishes expiry from every
// other failure so callers can decide whether to attempt refresh.
func (s *AccessTokenSigner) Verify(token string, now time.Time) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", ErrTokenInvalid
	}
	// The header must declare HS256: any other algorithm (notably "none"
	// or an RSA algorithm) is rejected before any key material is used.
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", ErrTokenInvalid
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "HS256" {
		return "", ErrTokenInvalid
	}

	// Recompute the signature and compare in constant time.
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(signingInput))
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", ErrTokenInvalid
	}
	if subtle.ConstantTimeCompare(mac.Sum(nil), signature) != 1 {
		return "", ErrTokenInvalid
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrTokenInvalid
	}
	var claims accessTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return "", ErrTokenInvalid
	}
	if claims.Issuer != accessTokenIssuer {
		return "", ErrTokenInvalid
	}
	if !domain.IsValidUserID(claims.Subject) {
		return "", ErrTokenInvalid
	}
	// A token must carry a real, well-formed expiry: a missing exp or an
	// expiry that does not post-date the issuance is malformed, not merely
	// expired.
	if claims.ExpiresAt <= 0 || claims.ExpiresAt <= claims.IssuedAt {
		return "", ErrTokenInvalid
	}
	if now.Unix() >= claims.ExpiresAt {
		return "", ErrTokenExpired
	}
	return claims.Subject, nil
}
