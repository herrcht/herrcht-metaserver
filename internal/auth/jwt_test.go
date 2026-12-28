package auth

import (
	"context"
	"strings"
	"testing"
	"time"
)

const testKid = "test-kid-1"

// baseClaims returns a valid set of id_token claims anchored at now.
func baseClaims(now time.Time, iss, aud, nonce string) map[string]any {
	return map[string]any{
		"iss":            iss,
		"aud":            aud,
		"sub":            "google-sub-123",
		"exp":            now.Add(time.Hour).Unix(),
		"iat":            now.Unix(),
		"nonce":          nonce,
		"email_verified": true,
		"name":           "Ada Lovelace",
	}
}

func TestVerifyIDTokenValid(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cache := newTestJWKSCache(t, testKid)
	claims := baseClaims(now, "https://accounts.google.com", "client-123", "nonce-abc")
	token, err := signIDToken(sharedTestKey(t), testKid, claims, "")
	if err != nil {
		t.Fatalf("signIDToken() returned error: %v", err)
	}

	got, err := verifyIDToken(context.Background(), token, cache,
		"https://accounts.google.com", "client-123", "nonce-abc", now)
	if err != nil {
		t.Fatalf("verifyIDToken() returned error: %v", err)
	}
	if got.Sub != "google-sub-123" {
		t.Errorf("Sub = %q, want google-sub-123", got.Sub)
	}
	if got.EmailVerified == nil || !*got.EmailVerified {
		t.Errorf("EmailVerified = %v, want true", got.EmailVerified)
	}
	if got.Name != "Ada Lovelace" {
		t.Errorf("Name = %q, want Ada Lovelace", got.Name)
	}
}

func TestVerifyIDTokenAudienceArray(t *testing.T) {
	now := time.Now()
	cache := newTestJWKSCache(t, testKid)
	claims := baseClaims(now, "https://accounts.google.com", "client-123", "")
	claims["aud"] = []any{"client-123", "client-456"}
	token, err := signIDToken(sharedTestKey(t), testKid, claims, "")
	if err != nil {
		t.Fatalf("signIDToken() returned error: %v", err)
	}
	if _, err := verifyIDToken(context.Background(), token, cache,
		"https://accounts.google.com", "client-123", "", now); err != nil {
		t.Errorf("verifyIDToken(array aud) = %v, want nil", err)
	}
}

func TestVerifyIDTokenRejectsInvalid(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	key := sharedTestKey(t)

	tests := []struct {
		name        string
		mutate      func(claims map[string]any)
		wantSub     string
		algOverride string
		tamperSig   bool
	}{
		{name: "expired", mutate: func(c map[string]any) {
			c["exp"] = now.Add(-time.Hour).Unix()
		}, wantSub: "expired"},
		{name: "wrong issuer", mutate: func(c map[string]any) {
			c["iss"] = "https://evil.example.com"
		}, wantSub: "issuer"},
		{name: "wrong audience", mutate: func(c map[string]any) {
			c["aud"] = "some-other-client"
		}, wantSub: "audience"},
		{name: "nonce mismatch", mutate: func(c map[string]any) {
			c["nonce"] = "different-nonce"
		}, wantSub: "nonce"},
		{name: "alg none", algOverride: "none", wantSub: "alg"},
		{name: "alg HS256 confusion", algOverride: "HS256", wantSub: "alg"},
		{name: "tampered signature", tamperSig: true, wantSub: "signature"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := newTestJWKSCache(t, testKid)
			claims := baseClaims(now, "https://accounts.google.com", "client-123", "nonce-abc")
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			token, err := signIDToken(key, testKid, claims, tt.algOverride)
			if err != nil {
				t.Fatalf("signIDToken() returned error: %v", err)
			}
			if tt.tamperSig {
				parts := strings.Split(token, ".")
				// Flip a middle character of the signature (a trailing
				// character could encode into identical padding bits).
				mid := len(parts[2]) / 2
				replacement := byte('C')
				if parts[2][mid] == 'C' {
					replacement = 'D'
				}
				token = parts[0] + "." + parts[1] + "." +
					parts[2][:mid] + string(replacement) + parts[2][mid+1:]
			}
			_, err = verifyIDToken(context.Background(), token, cache,
				"https://accounts.google.com", "client-123", "nonce-abc", now)
			if err == nil {
				t.Fatalf("verifyIDToken() = nil, want error mentioning %q", tt.wantSub)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("verifyIDToken() error = %v, want it to mention %q", err, tt.wantSub)
			}
		})
	}
}

func TestVerifyIDTokenRejectsUnknownKid(t *testing.T) {
	now := time.Now()
	cache := newTestJWKSCache(t, "other-kid") // serves a different kid
	claims := baseClaims(now, "https://accounts.google.com", "client-123", "")
	token, err := signIDToken(sharedTestKey(t), testKid, claims, "")
	if err != nil {
		t.Fatalf("signIDToken() returned error: %v", err)
	}
	if _, err := verifyIDToken(context.Background(), token, cache,
		"https://accounts.google.com", "client-123", "", now); err == nil {
		t.Errorf("verifyIDToken(unknown kid) = nil, want error")
	}
}

func TestVerifyIDTokenRejectsMalformed(t *testing.T) {
	cache := newTestJWKSCache(t, testKid)
	for _, token := range []string{"", "only.two", "a.b.c.d", "!!!.###.$$$"} {
		if _, err := verifyIDToken(context.Background(), token, cache,
			"https://accounts.google.com", "client-123", "", time.Now()); err == nil {
			t.Errorf("verifyIDToken(%q) = nil, want error", token)
		}
	}
}
