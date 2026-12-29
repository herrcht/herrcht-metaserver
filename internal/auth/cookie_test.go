package auth

import (
	"strings"
	"testing"
)

const testCookieUUID = "33333333-3333-4333-8333-333333333333"

type cookiePayload struct {
	UserID string `json:"uid"`
	Name   string `json:"name"`
}

func TestSealerRoundTrip(t *testing.T) {
	sealer, err := NewSealer("test-secret-value")
	if err != nil {
		t.Fatalf("NewSealer() returned error: %v", err)
	}
	want := cookiePayload{UserID: testCookieUUID, Name: "Ada"}
	sealed, err := sealer.Seal(want)
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	var got cookiePayload
	if err := sealer.Open(sealed, &got); err != nil {
		t.Fatalf("Open() returned error: %v", err)
	}
	if got != want {
		t.Errorf("Open() = %+v, want %+v", got, want)
	}
}

func TestSealerUsesFreshNoncePerSeal(t *testing.T) {
	sealer, err := NewSealer("test-secret-value")
	if err != nil {
		t.Fatalf("NewSealer() returned error: %v", err)
	}
	payload := cookiePayload{UserID: testCookieUUID, Name: "same"}
	first, err := sealer.Seal(payload)
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	second, err := sealer.Seal(payload)
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	if first == second {
		t.Errorf("identical payloads produced identical cookie values; nonce is not fresh")
	}
}

func TestSealerRejectsTamperedCookie(t *testing.T) {
	sealer, err := NewSealer("test-secret-value")
	if err != nil {
		t.Fatalf("NewSealer() returned error: %v", err)
	}
	sealed, err := sealer.Seal(cookiePayload{UserID: testCookieUUID, Name: "Grace"})
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	// Flip a character in the ciphertext portion.
	tampered := []byte(sealed)
	for i := range tampered {
		if tampered[i] == 'A' {
			tampered[i] = 'B'
		} else if tampered[i] == 'B' {
			tampered[i] = 'A'
		} else {
			tampered[i] = 'A'
			break
		}
	}
	var got cookiePayload
	if err := sealer.Open(string(tampered), &got); err == nil {
		t.Errorf("Open(tampered) = nil, want ErrCookieInvalid")
	} else if !strings.Contains(err.Error(), "invalid cookie") {
		t.Errorf("Open(tampered) error = %v, want invalid-cookie error", err)
	}
}

func TestSealerRejectsWrongKey(t *testing.T) {
	other, err := NewSealer("a-completely-different-secret")
	if err != nil {
		t.Fatalf("NewSealer() returned error: %v", err)
	}
	sealed, err := other.Seal(cookiePayload{UserID: testCookieUUID})
	if err != nil {
		t.Fatalf("Seal() returned error: %v", err)
	}
	wrongKey, err := NewSealer("yet-another-secret")
	if err != nil {
		t.Fatalf("NewSealer() returned error: %v", err)
	}
	var got cookiePayload
	if err := wrongKey.Open(sealed, &got); err == nil {
		t.Errorf("Open with wrong key = nil, want error")
	}
}

func TestSealerRejectsGarbage(t *testing.T) {
	sealer, err := NewSealer("test-secret-value")
	if err != nil {
		t.Fatalf("NewSealer() returned error: %v", err)
	}
	for _, value := range []string{"", "!!!not-base64!!!", "aGk="} {
		var got cookiePayload
		if err := sealer.Open(value, &got); err == nil {
			t.Errorf("Open(%q) = nil, want error", value)
		}
	}
}

func TestNewSealerRejectsEmptySecret(t *testing.T) {
	if _, err := NewSealer(""); err == nil {
		t.Errorf("NewSealer(\"\") = nil, want error")
	}
}
