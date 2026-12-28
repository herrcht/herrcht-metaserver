package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// idTokenClaims is the subset of Google OIDC id_token claims required by
// the login flow. The email address and picture claims are deliberately
// absent: neither is stored, returned, or logged.
type idTokenClaims struct {
	Iss           string  `json:"iss"`
	Aud           any     `json:"aud"` // string or []string
	Sub           string  `json:"sub"`
	Exp           float64 `json:"exp"`
	Iat           float64 `json:"iat"`
	Nonce         string  `json:"nonce"`
	EmailVerified *bool   `json:"email_verified"`
	Name          string  `json:"name"`
}

// jwtHeader is the decoded JOSE header of an id_token.
type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// verifyIDToken validates a Google OIDC id_token: RS256 signature against
// the issuer's JWKS, plus iss, aud, exp, and (when expectedNonce is
// non-empty) nonce. It never trusts unsigned or differently signed tokens.
func verifyIDToken(ctx context.Context, token string, cache *jwksCache, issuer, audience, expectedNonce string, now time.Time) (*idTokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("auth: id_token must have three segments")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("auth: decode id_token header: %w", err)
	}
	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("auth: parse id_token header: %w", err)
	}
	// Only RS256 is accepted; "none", HS256, and anything else are rejected.
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("auth: unsupported id_token alg %q", header.Alg)
	}
	if header.Kid == "" {
		return nil, fmt.Errorf("auth: id_token header is missing kid")
	}

	key, err := cache.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("auth: decode id_token signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return nil, fmt.Errorf("auth: id_token signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("auth: decode id_token payload: %w", err)
	}
	var claims idTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("auth: parse id_token claims: %w", err)
	}

	if claims.Iss != issuer {
		return nil, fmt.Errorf("auth: id_token issuer %q does not match %q", claims.Iss, issuer)
	}
	if !audienceMatches(claims.Aud, audience) {
		return nil, fmt.Errorf("auth: id_token audience does not include the configured client ID")
	}
	if now.Unix() >= int64(claims.Exp) {
		return nil, fmt.Errorf("auth: id_token has expired")
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, fmt.Errorf("auth: id_token nonce mismatch")
	}
	return &claims, nil
}

// audienceMatches reports whether a JWT aud claim (string or array)
// contains the expected audience.
func audienceMatches(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// jwksCache fetches and caches an issuer's JSON Web Key Set, refetching on
// TTL expiry or when an unknown kid is requested.
type jwksCache struct {
	url     string
	client  *http.Client
	ttl     time.Duration
	now     func() time.Time
	mu      sync.Mutex
	fetched time.Time
	keys    map[string]*rsa.PublicKey
}

// jwksDocument is the shape of a JWKS endpoint response.
type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

// jwk is a single JSON Web Key (RSA signing keys only).
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// setURL points the cache at a JWKS endpoint (called after OIDC
// discovery).
func (c *jwksCache) setURL(u string) {
	c.mu.Lock()
	c.url = u
	c.mu.Unlock()
}

// key returns the RSA public key for kid, refreshing the cache when needed.
func (c *jwksCache) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.url == "" {
		return nil, fmt.Errorf("auth: JWKS endpoint is not configured")
	}
	if err := c.refreshLocked(ctx, false); err != nil {
		return nil, err
	}
	if key, ok := c.keys[kid]; ok {
		return key, nil
	}
	// Unknown kid: the issuer may have rotated keys; force one refetch.
	if err := c.refreshLocked(ctx, true); err != nil {
		return nil, err
	}
	if key, ok := c.keys[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("auth: signing key %q not found in JWKS", kid)
}

// refreshLocked reloads the JWKS when stale or when force is set. The
// caller must hold c.mu.
func (c *jwksCache) refreshLocked(ctx context.Context, force bool) error {
	fresh := !c.fetched.IsZero() && c.now().Sub(c.fetched) < c.ttl
	if fresh && !force {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return fmt.Errorf("auth: build JWKS request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("auth: fetch JWKS: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("auth: JWKS endpoint returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("auth: read JWKS response: %w", err)
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("auth: parse JWKS response: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kid == "" || k.Kty != "RSA" {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		key, err := parseRSAJWK(k)
		if err != nil {
			continue // skip malformed keys rather than failing the whole set
		}
		keys[k.Kid] = key
	}
	if len(keys) == 0 {
		return fmt.Errorf("auth: JWKS response contained no usable RSA signing keys")
	}
	c.keys = keys
	c.fetched = c.now()
	return nil
}

// parseRSAJWK converts an RSA JWK into an *rsa.PublicKey, enforcing a
// minimum modulus size.
func parseRSAJWK(k jwk) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("auth: decode JWK modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("auth: decode JWK exponent: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)
	e := new(big.Int).SetBytes(eBytes)
	if !e.IsInt64() {
		return nil, fmt.Errorf("auth: JWK exponent out of range")
	}
	if n.BitLen() < 2048 {
		return nil, fmt.Errorf("auth: JWK modulus smaller than 2048 bits")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}
