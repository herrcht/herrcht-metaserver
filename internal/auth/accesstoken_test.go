package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

const (
	testAccessUUID1 = "11111111-1111-4111-8111-111111111111"
	testAccessUUID2 = "22222222-2222-4222-8222-222222222222"
)

func newTestSigner(t *testing.T) *AccessTokenSigner {
	t.Helper()
	signer, err := NewAccessTokenSigner(testCookieSecret)
	if err != nil {
		t.Fatalf("NewAccessTokenSigner() returned error: %v", err)
	}
	return signer
}

func TestAccessTokenSignVerifyRoundTrip(t *testing.T) {
	signer := newTestSigner(t)
	now := baseTestTime

	token, err := signer.Sign(testAccessUUID1, now, 15*time.Minute)
	if err != nil {
		t.Fatalf("Sign() returned error: %v", err)
	}
	userID, err := signer.Verify(token, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("Verify() returned error: %v", err)
	}
	if userID != testAccessUUID1 {
		t.Errorf("userID = %q, want %q", userID, testAccessUUID1)
	}

	// The claims are minimal: iss, sub, iat, exp only.
	parts := splitToken(t, token)
	var claims map[string]any
	if err := json.Unmarshal(base64RawURL(t, parts[1]), &claims); err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	if len(claims) != 4 {
		t.Errorf("claims = %v, want exactly iss/sub/iat/exp", claims)
	}
	if claims["iss"] != accessTokenIssuer {
		t.Errorf("iss = %v, want %q", claims["iss"], accessTokenIssuer)
	}
	if claims["sub"] != testAccessUUID1 {
		t.Errorf("sub = %v, want %q", claims["sub"], testAccessUUID1)
	}
}

func TestAccessTokenExpired(t *testing.T) {
	signer := newTestSigner(t)
	now := baseTestTime

	token, err := signer.Sign(testAccessUUID2, now, 15*time.Minute)
	if err != nil {
		t.Fatalf("Sign() returned error: %v", err)
	}
	// One second past the expiry: expired, and distinguishable from
	// invalid so callers can attempt refresh rotation.
	if _, err := signer.Verify(token, now.Add(15*time.Minute+time.Second)); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Verify(past expiry) = %v, want ErrTokenExpired", err)
	}
	// Exactly at the expiry boundary: also expired.
	if _, err := signer.Verify(token, now.Add(15*time.Minute)); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("Verify(at expiry) = %v, want ErrTokenExpired", err)
	}
}

func TestAccessTokenTamperedSignature(t *testing.T) {
	signer := newTestSigner(t)
	token, err := signer.Sign(testAccessUUID2, baseTestTime, time.Hour)
	if err != nil {
		t.Fatalf("Sign() returned error: %v", err)
	}
	parts := splitToken(t, token)
	// Flip the last character of the signature.
	sig := []byte(parts[2])
	if sig[len(sig)-1] == 'A' {
		sig[len(sig)-1] = 'B'
	} else {
		sig[len(sig)-1] = 'A'
	}
	tampered := parts[0] + "." + parts[1] + "." + string(sig)
	if _, err := signer.Verify(tampered, baseTestTime); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("Verify(tampered signature) = %v, want ErrTokenInvalid", err)
	}
}

func TestAccessTokenWrongKey(t *testing.T) {
	other, err := NewAccessTokenSigner("a-completely-different-secret-key!")
	if err != nil {
		t.Fatalf("NewAccessTokenSigner() returned error: %v", err)
	}
	token, err := other.Sign(testAccessUUID2, baseTestTime, time.Hour)
	if err != nil {
		t.Fatalf("Sign() returned error: %v", err)
	}
	signer := newTestSigner(t)
	if _, err := signer.Verify(token, baseTestTime); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("Verify(token from another key) = %v, want ErrTokenInvalid", err)
	}
}

func TestAccessTokenRejectsForeignIssuer(t *testing.T) {
	signer := newTestSigner(t)
	// Forge a token signed with the real key but a foreign issuer.
	header := base64RawEncode(t, map[string]string{"alg": "HS256", "typ": "JWT"})
	payload := base64RawEncode(t, map[string]any{
		"iss": "some-other-service",
		"sub": testAccessUUID2,
		"iat": baseTestTime.Unix(),
		"exp": baseTestTime.Add(time.Hour).Unix(),
	})
	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, signer.key)
	mac.Write([]byte(signingInput))
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if _, err := signer.Verify(token, baseTestTime); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("Verify(foreign issuer) = %v, want ErrTokenInvalid", err)
	}
}

func TestAccessTokenRejectsMalformedAndHostileHeaders(t *testing.T) {
	signer := newTestSigner(t)
	for name, token := range map[string]string{
		"not a token":    "abc",
		"two segments":   "a.b",
		"four segments":  "a.b.c.d",
		"empty segments": "...",
		"invalid base64": "!!!.???.***",
		"alg none":       forgeHeaderToken(t, signer, map[string]string{"alg": "none", "typ": "JWT"}),
		"alg HS512":      forgeHeaderToken(t, signer, map[string]string{"alg": "HS512", "typ": "JWT"}),
		"alg RS256":      forgeHeaderToken(t, signer, map[string]string{"alg": "RS256", "typ": "JWT"}),
		"non-uuid sub":   forgeClaimsToken(t, signer, map[string]any{"sub": "admin", "exp": baseTestTime.Add(time.Hour).Unix()}),
		"legacy int sub": forgeClaimsToken(t, signer, map[string]any{"sub": "7", "exp": baseTestTime.Add(time.Hour).Unix()}),
		"negative sub":   forgeClaimsToken(t, signer, map[string]any{"sub": "-1", "exp": baseTestTime.Add(time.Hour).Unix()}),
		"nil uuid sub":   forgeClaimsToken(t, signer, map[string]any{"sub": "00000000-0000-0000-0000-000000000000", "exp": baseTestTime.Add(time.Hour).Unix()}),
		"exp before iat": forgeClaimsToken(t, signer, map[string]any{"sub": testAccessUUID2, "iat": baseTestTime.Unix(), "exp": baseTestTime.Add(-time.Hour).Unix()}),
		"missing exp":    forgeClaimsToken(t, signer, map[string]any{"sub": testAccessUUID2, "iat": baseTestTime.Unix()}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := signer.Verify(token, baseTestTime); !errors.Is(err, ErrTokenInvalid) {
				t.Errorf("Verify(%s) = %v, want ErrTokenInvalid", name, err)
			}
		})
	}
}

func TestAccessTokenSignRejectsInvalidUserID(t *testing.T) {
	signer := newTestSigner(t)
	for _, id := range []string{"", "7", "00000000-0000-0000-0000-000000000000", "11111111-1111-4111-8111-11111111111A"} {
		if _, err := signer.Sign(id, baseTestTime, time.Hour); err == nil {
			t.Errorf("Sign(%q) = nil, want invalid user ID error", id)
		}
	}
}

func TestAccessTokenSignerRejectsEmptySecret(t *testing.T) {
	if _, err := NewAccessTokenSigner(""); err == nil {
		t.Errorf("NewAccessTokenSigner(\"\") = nil, want error")
	}
}

// forgeHeaderToken signs valid claims with a hostile JOSE header (the
// signature is computed over the forged header, so only the algorithm
// check can reject it).
func forgeHeaderToken(t *testing.T, signer *AccessTokenSigner, header map[string]string) string {
	t.Helper()
	payload := base64RawEncode(t, map[string]any{
		"iss": accessTokenIssuer,
		"sub": testAccessUUID2,
		"iat": baseTestTime.Unix(),
		"exp": baseTestTime.Add(time.Hour).Unix(),
	})
	headerB64 := base64RawEncode(t, header)
	signingInput := headerB64 + "." + payload
	mac := hmac.New(sha256.New, signer.key)
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// forgeClaimsToken signs a token with the real key and a hostile claim set.
func forgeClaimsToken(t *testing.T, signer *AccessTokenSigner, claims map[string]any) string {
	t.Helper()
	if _, ok := claims["iss"]; !ok {
		claims["iss"] = accessTokenIssuer
	}
	headerB64 := base64RawEncode(t, map[string]string{"alg": "HS256", "typ": "JWT"})
	payloadB64 := base64RawEncode(t, claims)
	signingInput := headerB64 + "." + payloadB64
	mac := hmac.New(sha256.New, signer.key)
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func splitToken(t *testing.T, token string) []string {
	t.Helper()
	parts := splitDots(token)
	if len(parts) != 3 {
		t.Fatalf("token has %d segments, want 3", len(parts))
	}
	return parts
}

func splitDots(token string) []string {
	var out []string
	start := 0
	for i := range token {
		if token[i] == '.' {
			out = append(out, token[start:i])
			start = i + 1
		}
	}
	return append(out, token[start:])
}

func base64RawURL(t *testing.T, value string) []byte {
	t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("decode base64url %q: %v", value, err)
	}
	return data
}

func base64RawEncode(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %v: %v", v, err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}
