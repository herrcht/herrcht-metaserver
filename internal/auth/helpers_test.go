package auth

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Shared RSA test key, generated once per test binary.
var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
	testKeyErr  error
)

func sharedTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		testKey, testKeyErr = rsa.GenerateKey(rand.Reader, 2048)
	})
	if testKeyErr != nil {
		t.Fatalf("generate shared test RSA key: %v", testKeyErr)
	}
	return testKey
}

// signIDToken builds an RS256 JWT from raw claims. overrideAlg signs with
// HMAC-SHA256 instead, used to test algorithm-confusion rejection.
func signIDToken(key *rsa.PrivateKey, kid string, claims map[string]any, overrideAlg string) (string, error) {
	alg := "RS256"
	if overrideAlg != "" {
		alg = overrideAlg
	}
	header := map[string]any{"alg": alg, "kid": kid, "typ": "JWT"}
	hBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." +
		base64.RawURLEncoding.EncodeToString(pBytes)

	var signature []byte
	if alg == "HS256" {
		mac := hmac.New(sha256.New, []byte("attacker-controlled-key"))
		mac.Write([]byte(signingInput))
		signature = mac.Sum(nil)
	} else {
		digest := sha256.Sum256([]byte(signingInput))
		signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			return "", err
		}
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// newTestJWKSCache serves the shared test key's JWKS from an httptest
// server and returns a cache pointed at it.
func newTestJWKSCache(t *testing.T, kid string) *jwksCache {
	t.Helper()
	key := sharedTestKey(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": n, "e": e,
			}},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &jwksCache{url: srv.URL + "/jwks", client: srv.Client(), ttl: time.Hour, now: time.Now}
}

func boolPtr(b bool) *bool { return &b }

// testClock is a manually advanced clock for expiry-sensitive tests.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock(t time.Time) *testClock { return &testClock{t: t} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}
