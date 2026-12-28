// Package auth implements stateless OIDC/OAuth2 authentication for the
// herrcht metaserver. Provider tokens never touch the database: sessions
// live exclusively in encrypted (AES-256-GCM), signed HTTP-only cookies.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Cookie names used by the authentication flow.
const (
	// SessionCookieName carries the encrypted, stateless auth session.
	SessionCookieName = "metaserver_session"
	// TxCookieName carries the short-lived encrypted OAuth transaction
	// (PKCE verifier, state, nonce, and return path).
	TxCookieName = "metaserver_oauth_tx"
	// CSRFCookieName carries the double-submit CSRF token. It is
	// deliberately NOT HttpOnly so the web UI can mirror it into the
	// X-CSRF-Token header.
	CSRFCookieName = "metaserver_csrf"
)

// Cookie lifetimes.
const (
	// SessionCookieMaxAge is the lifetime of the auth session cookie.
	SessionCookieMaxAge = 30 * 24 * time.Hour
	// TxCookieMaxAge is the lifetime of the OAuth transaction cookie; an
	// authorization round-trip must complete well within this window.
	TxCookieMaxAge = 10 * time.Minute
)

// ErrCookieInvalid indicates a cookie that is missing, tampered with, or
// sealed under a different key.
var ErrCookieInvalid = errors.New("auth: invalid cookie")

// cookieSecretInfo is the HKDF context binding the derived key to this
// service and purpose, preventing key-reuse across contexts.
const cookieSecretInfo = "herrcht-metaserver auth cookie v1"

// Sealer encrypts and authenticates cookie payloads with AES-256-GCM.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer derives a 256-bit AEAD key from the configured secret via
// HKDF-SHA256 and builds the AES-GCM cipher.
func NewSealer(secret string) (*Sealer, error) {
	if secret == "" {
		return nil, fmt.Errorf("auth: cookie secret must not be empty")
	}
	master, err := hkdf.Extract(sha256.New, []byte(secret), nil)
	if err != nil {
		return nil, fmt.Errorf("auth: derive cookie key: %w", err)
	}
	key, err := hkdf.Expand(sha256.New, master, cookieSecretInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("auth: expand cookie key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("auth: new cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("auth: new gcm: %w", err)
	}
	return &Sealer{aead: aead}, nil
}

// Seal JSON-encodes v and seals it into a base64url cookie value. A fresh
// random nonce is used for every seal, so identical payloads produce
// different cookie values.
func (s *Sealer) Seal(v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("auth: marshal cookie payload: %w", err)
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("auth: generate nonce: %w", err)
	}
	sealed := s.aead.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decodes and opens a sealed cookie value into v. Any tampering, key
// mismatch, or corruption yields ErrCookieInvalid.
func (s *Sealer) Open(value string, v any) error {
	if value == "" {
		return ErrCookieInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return ErrCookieInvalid
	}
	if len(raw) < s.aead.NonceSize() {
		return ErrCookieInvalid
	}
	nonce := raw[:s.aead.NonceSize()]
	plain, err := s.aead.Open(nil, nonce, raw[s.aead.NonceSize():], nil)
	if err != nil {
		return ErrCookieInvalid
	}
	if err := json.Unmarshal(plain, v); err != nil {
		return ErrCookieInvalid
	}
	return nil
}

// cookieOptions bundles the security flags shared by all auth cookies.
type cookieOptions struct {
	secure   bool
	sameSite http.SameSite
}

// randomToken returns a random URL-safe token of n bytes, base64url encoded
// without padding.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("auth: generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
