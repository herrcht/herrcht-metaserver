package storage

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

func testUserRepo(t *testing.T) (*UserRepository, *DB) {
	t.Helper()
	db := openTestDB(t)
	return NewUserRepository(db), db
}

func TestUpsertUserCreatesMinimalProfile(t *testing.T) {
	repo, _ := testUserRepo(t)
	ctx := context.Background()

	user, err := repo.UpsertUser(ctx, domain.ProviderGoogle, "google-sub-1", "Ada", "https://example.com/avatar.png")
	if err != nil {
		t.Fatalf("UpsertUser() returned error: %v", err)
	}
	if user.ID == 0 {
		t.Errorf("user.ID = %d, want a generated internal ID", user.ID)
	}
	if user.Provider != domain.ProviderGoogle || user.ProviderUserID != "google-sub-1" {
		t.Errorf("user identity = (%q, %q), want (google, google-sub-1)", user.Provider, user.ProviderUserID)
	}
	if user.DisplayName != "Ada" {
		t.Errorf("DisplayName = %q, want %q", user.DisplayName, "Ada")
	}
	if user.AvatarURL != "https://example.com/avatar.png" {
		t.Errorf("AvatarURL = %q, want the provider avatar", user.AvatarURL)
	}
	if user.CreatedAt.IsZero() || user.UpdatedAt.IsZero() {
		t.Errorf("timestamps are zero: created=%v updated=%v", user.CreatedAt, user.UpdatedAt)
	}
}

func TestUpsertUserUpdatesInPlace(t *testing.T) {
	repo, _ := testUserRepo(t)
	ctx := context.Background()

	first, err := repo.UpsertUser(ctx, domain.ProviderDiscord, "discord-1", "Old Name", "")
	if err != nil {
		t.Fatalf("first UpsertUser() returned error: %v", err)
	}
	if first.AvatarURL != "" {
		t.Errorf("AvatarURL = %q, want empty for a NULL avatar", first.AvatarURL)
	}

	time.Sleep(10 * time.Millisecond) // ensure updated_at moves forward
	second, err := repo.UpsertUser(ctx, domain.ProviderDiscord, "discord-1", "New Name", "https://cdn.example.com/a.png")
	if err != nil {
		t.Fatalf("second UpsertUser() returned error: %v", err)
	}
	if second.ID != first.ID {
		t.Errorf("user ID changed on upsert: %d -> %d, want the same internal ID", first.ID, second.ID)
	}
	if second.DisplayName != "New Name" {
		t.Errorf("DisplayName = %q, want %q", second.DisplayName, "New Name")
	}
	if second.AvatarURL != "https://cdn.example.com/a.png" {
		t.Errorf("AvatarURL = %q, want the updated avatar", second.AvatarURL)
	}
	if !second.UpdatedAt.After(first.UpdatedAt) {
		t.Errorf("UpdatedAt = %v, want it after %v", second.UpdatedAt, first.UpdatedAt)
	}
	if !second.CreatedAt.Equal(first.CreatedAt) {
		t.Errorf("CreatedAt changed on upsert: %v -> %v", first.CreatedAt, second.CreatedAt)
	}
}

func TestUpsertUserSameIDDifferentProviders(t *testing.T) {
	repo, _ := testUserRepo(t)
	ctx := context.Background()

	googleUser, err := repo.UpsertUser(ctx, domain.ProviderGoogle, "same-id", "G", "")
	if err != nil {
		t.Fatalf("google UpsertUser() returned error: %v", err)
	}
	discordUser, err := repo.UpsertUser(ctx, domain.ProviderDiscord, "same-id", "D", "")
	if err != nil {
		t.Fatalf("discord UpsertUser() returned error: %v", err)
	}
	if googleUser.ID == discordUser.ID {
		t.Errorf("both providers share user ID %d; UNIQUE(provider, provider_user_id) must keep them distinct", googleUser.ID)
	}
}

func TestUpsertUserEmptyAvatarStoredAsNull(t *testing.T) {
	repo, db := testUserRepo(t)
	ctx := context.Background()

	if _, err := repo.UpsertUser(ctx, domain.ProviderGoogle, "no-avatar", "No Avatar", ""); err != nil {
		t.Fatalf("UpsertUser() returned error: %v", err)
	}
	var avatar sql.NullString
	if err := db.QueryRow(`SELECT avatar_url FROM users WHERE provider_user_id = 'no-avatar'`).Scan(&avatar); err != nil {
		t.Fatalf("query avatar: %v", err)
	}
	if avatar.Valid {
		t.Errorf("avatar_url = %q, want NULL in the database", avatar.String)
	}
}

func TestUpsertUserRejectsInvalidProvider(t *testing.T) {
	repo, _ := testUserRepo(t)
	if _, err := repo.UpsertUser(context.Background(), "github", "x", "Y", ""); err == nil {
		t.Errorf("UpsertUser(github) = nil, want provider validation error")
	}
}

func TestGetByID(t *testing.T) {
	repo, _ := testUserRepo(t)
	ctx := context.Background()

	created, err := repo.UpsertUser(ctx, domain.ProviderGoogle, "get-by-id", "Grace", "")
	if err != nil {
		t.Fatalf("UpsertUser() returned error: %v", err)
	}
	found, err := repo.GetByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetByID() returned error: %v", err)
	}
	if found.ProviderUserID != "get-by-id" || found.DisplayName != "Grace" {
		t.Errorf("GetByID() = %+v, want the created user", found)
	}

	if _, err := repo.GetByID(ctx, created.ID+1000); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("GetByID(unknown) = %v, want ErrUserNotFound", err)
	}
}
