package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

const testAvatarConfig = `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}`

func testAccountRepo(t *testing.T) (*AccountRepository, *DB) {
	t.Helper()
	db := openTestDB(t)
	return NewAccountRepository(db), db
}

func TestCreateUserWithIdentity(t *testing.T) {
	repo, db := testAccountRepo(t)
	ctx := context.Background()

	user, created, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "google-sub-1", "Ada", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	if !created {
		t.Errorf("created = false, want true for a new account")
	}
	if !domain.IsValidUserID(user.ID) {
		t.Errorf("user.ID = %q, want a generated UUIDv4", user.ID)
	}
	if user.DisplayName != "Ada" || user.AvatarConfig != testAvatarConfig {
		t.Errorf("user = %+v, want the requested profile", user)
	}
	if user.CreatedAt.IsZero() || user.UpdatedAt.IsZero() {
		t.Errorf("timestamps are zero: created=%v updated=%v", user.CreatedAt, user.UpdatedAt)
	}
	// The identity row must exist and point at the account.
	identity, err := repo.FindIdentity(ctx, domain.ProviderGoogle, "google-sub-1")
	if err != nil {
		t.Fatalf("FindIdentity() returned error: %v", err)
	}
	if identity.UserID != user.ID {
		t.Errorf("identity.UserID = %q, want %q", identity.UserID, user.ID)
	}
	// Registration assigns the default USER role in the same transaction.
	var roleCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_id = ? AND r.code = 'USER'`, user.ID).Scan(&roleCount); err != nil {
		t.Fatalf("count default roles: %v", err)
	}
	if roleCount != 1 {
		t.Errorf("default USER role assignments = %d, want 1", roleCount)
	}
	// The users table holds no provider columns anymore.
	var columns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name IN ('provider', 'provider_user_id', 'avatar_url')`).Scan(&columns); err != nil {
		t.Fatalf("count legacy columns: %v", err)
	}
	if columns != 0 {
		t.Errorf("users table still has %d legacy columns", columns)
	}
}

func TestCreateUserWithIdentityDuplicateReturnsExisting(t *testing.T) {
	repo, db := testAccountRepo(t)
	ctx := context.Background()

	first, created, err := repo.CreateUserWithIdentity(ctx, domain.ProviderDiscord, "discord-1", "First", testAvatarConfig)
	if err != nil || !created {
		t.Fatalf("first CreateUserWithIdentity() = (%v, %v, %v)", first, created, err)
	}
	second, created, err := repo.CreateUserWithIdentity(ctx, domain.ProviderDiscord, "discord-1", "Second", testAvatarConfig)
	if err != nil {
		t.Fatalf("second CreateUserWithIdentity() returned error: %v", err)
	}
	if created {
		t.Errorf("created = true for an already linked identity, want false")
	}
	if second.ID != first.ID {
		t.Errorf("duplicate identity created a second account (%q != %q)", second.ID, first.ID)
	}
	if second.DisplayName != "First" {
		t.Errorf("DisplayName = %q, want the existing account's name (not overwritten)", second.DisplayName)
	}
	var userCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if userCount != 1 {
		t.Errorf("users = %d, want 1", userCount)
	}
}

func TestCreateUserWithIdentitySameIDDifferentProviders(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	googleUser, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "same-id", "G", testAvatarConfig)
	if err != nil {
		t.Fatalf("google CreateUserWithIdentity() returned error: %v", err)
	}
	discordUser, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderDiscord, "same-id", "D", testAvatarConfig)
	if err != nil {
		t.Fatalf("discord CreateUserWithIdentity() returned error: %v", err)
	}
	if googleUser.ID == discordUser.ID {
		t.Errorf("both providers share user ID %q; identities must keep accounts distinct", googleUser.ID)
	}
}

func TestCreateUserWithIdentityRejectsInvalidInput(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	if _, _, err := repo.CreateUserWithIdentity(ctx, "github", "x", "Y", testAvatarConfig); err == nil {
		t.Errorf("CreateUserWithIdentity(github) = nil, want provider validation error")
	}
	if _, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "", "Y", testAvatarConfig); err == nil {
		t.Errorf("CreateUserWithIdentity(empty subject) = nil, want validation error")
	}
}

func TestGetUserByID(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	created, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "get-by-id", "Grace", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	found, err := repo.GetUserByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetUserByID() returned error: %v", err)
	}
	if found.DisplayName != "Grace" || found.AvatarConfig != testAvatarConfig {
		t.Errorf("GetUserByID() = %+v, want the created user", found)
	}
	if _, err := repo.GetUserByID(ctx, domain.NewUserID()); !errors.Is(err, domain.ErrUserNotFound) {
		t.Errorf("GetUserByID(unknown) = %v, want domain.ErrUserNotFound", err)
	}
}

func TestUpdateUserProfile(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	created, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "upd-1", "Old Name", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	time.Sleep(10 * time.Millisecond) // ensure updated_at moves forward

	updated, err := repo.UpdateUserProfile(ctx, created.ID, domain.UserProfile{
		DisplayName:       "New Name",
		AvatarConfig:      `{"background":"dusk","head":"hex","eyes":"wink","mouth":"cat","headgear":"crown","accent":"violet"}`,
		ThemePreference:   domain.ThemeDark,
		PreferredLanguage: "pt",
	})
	if err != nil {
		t.Fatalf("UpdateUserProfile() returned error: %v", err)
	}
	if updated.DisplayName != "New Name" {
		t.Errorf("DisplayName = %q, want %q", updated.DisplayName, "New Name")
	}
	if updated.ThemePreference != domain.ThemeDark || updated.PreferredLanguage != "pt" {
		t.Errorf("preferences = (%q, %q), want (dark, pt)", updated.ThemePreference, updated.PreferredLanguage)
	}
	if updated.ID != created.ID {
		t.Errorf("ID changed on update: %q -> %q", created.ID, updated.ID)
	}
	if !updated.UpdatedAt.After(created.UpdatedAt) {
		t.Errorf("UpdatedAt = %v, want it after %v", updated.UpdatedAt, created.UpdatedAt)
	}
	if _, err := repo.UpdateUserProfile(ctx, domain.NewUserID(), domain.UserProfile{DisplayName: "X"}); !errors.Is(err, domain.ErrUserNotFound) {
		t.Errorf("UpdateUserProfile(unknown) = %v, want domain.ErrUserNotFound", err)
	}
}

func TestUserPreferenceDefaults(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	// New accounts get the system/default preferences from the schema.
	user, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "prefs-default", "Prefs", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	if user.ThemePreference != domain.ThemeSystem {
		t.Errorf("ThemePreference = %q, want %q", user.ThemePreference, domain.ThemeSystem)
	}
	if user.PreferredLanguage != domain.DefaultLanguage {
		t.Errorf("PreferredLanguage = %q, want %q", user.PreferredLanguage, domain.DefaultLanguage)
	}
}

func TestDeleteUserCascades(t *testing.T) {
	repo, db := testAccountRepo(t)
	ctx := context.Background()

	user, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "del-1", "Delete Me", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	// A second identity and a refresh token for the same account.
	if err := repo.AddIdentity(ctx, user.ID, domain.ProviderDiscord, "del-discord"); err != nil {
		t.Fatalf("AddIdentity() returned error: %v", err)
	}
	if err := repo.CreateRefreshToken(ctx, user.ID, "hash-delete-me", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateRefreshToken() returned error: %v", err)
	}

	if err := repo.DeleteUser(ctx, user.ID); err != nil {
		t.Fatalf("DeleteUser() returned error: %v", err)
	}
	for _, table := range []string{"users", "user_identities", "refresh_tokens"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s still has %d rows after account deletion; cascades must clean up", table, count)
		}
	}
	if err := repo.DeleteUser(ctx, user.ID); !errors.Is(err, domain.ErrUserNotFound) {
		t.Errorf("DeleteUser(unknown) = %v, want domain.ErrUserNotFound", err)
	}
}

func TestIdentitiesLookupAndRemoval(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	user, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "ident-1", "Identities", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	if err := repo.AddIdentity(ctx, user.ID, domain.ProviderDiscord, "ident-discord"); err != nil {
		t.Fatalf("AddIdentity() returned error: %v", err)
	}

	identities, err := repo.ListIdentities(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListIdentities() returned error: %v", err)
	}
	if len(identities) != 2 {
		t.Fatalf("ListIdentities() = %d, want 2", len(identities))
	}
	// Ordered by provider for deterministic output.
	if identities[0].Provider != domain.ProviderDiscord || identities[1].Provider != domain.ProviderGoogle {
		t.Errorf("identities not ordered by provider: %+v", identities)
	}

	own, err := repo.FindUserIdentity(ctx, user.ID, domain.ProviderGoogle)
	if err != nil {
		t.Fatalf("FindUserIdentity() returned error: %v", err)
	}
	if own.ProviderUserID != "ident-1" {
		t.Errorf("FindUserIdentity() = %+v, want the google link", own)
	}
	if _, err := repo.FindUserIdentity(ctx, user.ID, "unknown"); err == nil {
		t.Errorf("FindUserIdentity(invalid provider) = nil, want validation error")
	}

	if err := repo.RemoveIdentity(ctx, user.ID, domain.ProviderDiscord); err != nil {
		t.Fatalf("RemoveIdentity() returned error: %v", err)
	}
	if err := repo.RemoveIdentity(ctx, user.ID, domain.ProviderDiscord); !errors.Is(err, domain.ErrIdentityNotFound) {
		t.Errorf("RemoveIdentity(missing) = %v, want domain.ErrIdentityNotFound", err)
	}
	identities, err = repo.ListIdentities(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListIdentities() returned error: %v", err)
	}
	if len(identities) != 1 || identities[0].Provider != domain.ProviderGoogle {
		t.Errorf("identities after removal = %+v, want only google", identities)
	}
}

func TestAddIdentityConflicts(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()

	alice, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "conflict-google", "Alice", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	bob, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "conflict-google-2", "Bob", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	// Link a Discord identity to Alice.
	if err := repo.AddIdentity(ctx, alice.ID, domain.ProviderDiscord, "shared-discord"); err != nil {
		t.Fatalf("AddIdentity() returned error: %v", err)
	}
	// The same external identity cannot link to another account.
	if err := repo.AddIdentity(ctx, bob.ID, domain.ProviderDiscord, "shared-discord"); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("AddIdentity(duplicate external identity) = %v, want domain.ErrConflict", err)
	}
	// Alice cannot link a second Discord identity.
	if err := repo.AddIdentity(ctx, alice.ID, domain.ProviderDiscord, "other-discord"); !errors.Is(err, domain.ErrConflict) {
		t.Errorf("AddIdentity(second link for provider) = %v, want domain.ErrConflict", err)
	}
}

func TestRefreshTokenLifecycle(t *testing.T) {
	repo, db := testAccountRepo(t)
	ctx := context.Background()

	user, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "token-user", "Tokens", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	now := time.Now().UTC()

	if err := repo.CreateRefreshToken(ctx, user.ID, "hash-active", now.Add(time.Hour)); err != nil {
		t.Fatalf("CreateRefreshToken() returned error: %v", err)
	}
	if err := repo.CreateRefreshToken(ctx, user.ID, "hash-expired", now.Add(-time.Hour)); err != nil {
		t.Fatalf("CreateRefreshToken(expired) returned error: %v", err)
	}

	// Consuming the active token returns the owner and revokes the row.
	userID, err := repo.ConsumeRefreshToken(ctx, "hash-active", now)
	if err != nil {
		t.Fatalf("ConsumeRefreshToken() returned error: %v", err)
	}
	if userID != user.ID {
		t.Errorf("ConsumeRefreshToken() userID = %q, want %q", userID, user.ID)
	}
	var revoked bool
	if err := db.QueryRow(`SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE token_hash = 'hash-active'`).Scan(&revoked); err != nil {
		t.Fatalf("query revoked_at: %v", err)
	}
	if !revoked {
		t.Errorf("consumed token row was not revoked")
	}
	// Replay fails: the token is revoked.
	if _, err := repo.ConsumeRefreshToken(ctx, "hash-active", now); !errors.Is(err, domain.ErrTokenInvalid) {
		t.Errorf("ConsumeRefreshToken(replay) = %v, want domain.ErrTokenInvalid", err)
	}
	// Unknown tokens fail.
	if _, err := repo.ConsumeRefreshToken(ctx, "hash-unknown", now); !errors.Is(err, domain.ErrTokenInvalid) {
		t.Errorf("ConsumeRefreshToken(unknown) = %v, want domain.ErrTokenInvalid", err)
	}
	// Expired tokens fail.
	if _, err := repo.ConsumeRefreshToken(ctx, "hash-expired", now); !errors.Is(err, domain.ErrTokenInvalid) {
		t.Errorf("ConsumeRefreshToken(expired) = %v, want domain.ErrTokenInvalid", err)
	}

	// Revocation is idempotent and invalidates the token.
	if err := repo.RevokeRefreshToken(ctx, "hash-expired"); err != nil {
		t.Fatalf("RevokeRefreshToken() returned error: %v", err)
	}
	if err := repo.RevokeRefreshToken(ctx, "hash-expired"); err != nil {
		t.Fatalf("RevokeRefreshToken(repeat) returned error: %v", err)
	}
	if err := repo.RevokeRefreshToken(ctx, "hash-never-existed"); err != nil {
		t.Errorf("RevokeRefreshToken(unknown) = %v, want nil (idempotent)", err)
	}
	if _, err := repo.ConsumeRefreshToken(ctx, "hash-expired", now); !errors.Is(err, domain.ErrTokenInvalid) {
		t.Errorf("ConsumeRefreshToken(after revoke) = %v, want domain.ErrTokenInvalid", err)
	}
}

func TestCreateRefreshTokenRejectsEmptyHash(t *testing.T) {
	repo, _ := testAccountRepo(t)
	ctx := context.Background()
	user, _, err := repo.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "empty-hash", "E", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	if err := repo.CreateRefreshToken(ctx, user.ID, "", time.Now().Add(time.Hour)); err == nil {
		t.Errorf("CreateRefreshToken(empty hash) = nil, want validation error")
	}
}
