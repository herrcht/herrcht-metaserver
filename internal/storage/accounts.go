package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// AccountRepository persists internal accounts, their external provider
// identities (user_identities), and the hashed rotating refresh tokens
// (refresh_tokens). No emails, provider tokens, or admin flags are stored.
type AccountRepository struct {
	db *DB
}

// NewAccountRepository builds an account repository on top of an open
// database.
func NewAccountRepository(db *DB) *AccountRepository {
	return &AccountRepository{db: db}
}

// timestampLayout is the SQLite-friendly RFC 3339 variant used by the
// migration defaults ("%Y-%m-%dT%H:%M:%fZ"). PostgreSQL accepts the same
// ISO 8601 text for TIMESTAMPTZ columns.
const timestampLayout = "2006-01-02T15:04:05.000Z"

// ts formats a timestamp for storage. The fixed-width ISO 8601 layout
// keeps SQLite TEXT comparisons lexicographically correct.
func ts(t time.Time) string {
	return t.UTC().Format(timestampLayout)
}

// scanner abstracts *sql.Row for row scanning in tests.
type scanner interface {
	Scan(dest ...any) error
}

// toTime normalizes a driver timestamp value to UTC time.Time.
func toTime(v any) (time.Time, error) {
	switch t := v.(type) {
	case time.Time:
		return t.UTC(), nil
	case string:
		parsed, err := time.Parse(time.RFC3339Nano, t)
		if err != nil {
			return time.Time{}, err
		}
		return parsed.UTC(), nil
	case []byte:
		return toTime(string(t))
	default:
		return time.Time{}, fmt.Errorf("unsupported timestamp type %T", v)
	}
}

// isUniqueViolation reports whether err is a UNIQUE constraint violation.
// Detection is deliberately driver-agnostic: PostgreSQL reports SQLSTATE
// 23505 and "duplicate key", while the SQLite driver reports "UNIQUE
// constraint failed".
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "23505")
}

// GetUserByID loads an internal account by its ID.
func (r *AccountRepository) GetUserByID(ctx context.Context, id string) (*domain.User, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT id, display_name, avatar_config, theme_preference, preferred_language, created_at, updated_at
		 FROM users WHERE id = ?`, id)
	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrUserNotFound
		}
		return nil, err
	}
	return user, nil
}

// CreateUserWithIdentity atomically creates a new internal account and its
// first provider identity. It returns the account and true when a new row
// was created; when the identity already exists (a concurrent or repeated
// registration) it returns the winning account and false.
func (r *AccountRepository) CreateUserWithIdentity(ctx context.Context, provider, providerUserID, displayName, avatarConfig string) (*domain.User, bool, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, false, err
	}
	if providerUserID == "" {
		return nil, false, fmt.Errorf("storage: provider user ID must not be empty")
	}
	// Fast path: the identity may already exist (retry or concurrent
	// registration). UNIQUE(provider, provider_user_id) is the real guard.
	existing, err := r.FindIdentity(ctx, provider, providerUserID)
	if err == nil {
		user, uerr := r.GetUserByID(ctx, existing.UserID)
		if uerr != nil {
			return nil, false, uerr
		}
		return user, false, nil
	} else if !errors.Is(err, domain.ErrIdentityNotFound) {
		return nil, false, err
	}

	now := ts(time.Now().UTC())
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("storage: begin create user: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	userID := domain.NewUserID()
	_, err = tx.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)`,
		userID, displayName, avatarConfig, now, now)
	if err != nil {
		return nil, false, fmt.Errorf("storage: insert user: %w", err)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id, created_at)
		 VALUES (?, ?, ?, ?)`,
		userID, provider, providerUserID, now)
	if err != nil {
		if isUniqueViolation(err) {
			// Lost a race with a concurrent registration of the same
			// identity: return the winning account instead of failing.
			winner, ferr := r.FindIdentity(ctx, provider, providerUserID)
			if ferr == nil {
				user, uerr := r.GetUserByID(ctx, winner.UserID)
				if uerr != nil {
					return nil, false, uerr
				}
				return user, false, nil
			}
		}
		return nil, false, fmt.Errorf("storage: insert identity: %w", err)
	}
	// Assign the default USER role inside the same transaction so a new
	// account is never born without its baseline role.
	var userRoleID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM roles WHERE code = 'USER'`).Scan(&userRoleID); err != nil {
		return nil, false, fmt.Errorf("storage: default USER role is missing (migration 005 not applied?): %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, ?)`,
		userID, userRoleID, now); err != nil {
		return nil, false, fmt.Errorf("storage: assign default role: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, fmt.Errorf("storage: commit create user: %w", err)
	}
	user, err := r.GetUserByID(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	return user, true, nil
}

// UpdateUserProfile applies the full editable profile (display name,
// avatar configuration, theme preference, preferred language) to an
// account in a single atomic UPDATE.
func (r *AccountRepository) UpdateUserProfile(ctx context.Context, id string, profile domain.UserProfile) (*domain.User, error) {
	var (
		user    domain.User
		created any
		updated any
	)
	err := r.db.QueryRowContext(ctx,
		`UPDATE users SET display_name = ?, avatar_config = ?, theme_preference = ?, preferred_language = ?, updated_at = ?
		 WHERE id = ? RETURNING id, display_name, avatar_config, theme_preference, preferred_language, created_at, updated_at`,
		profile.DisplayName, profile.AvatarConfig, profile.ThemePreference, profile.PreferredLanguage,
		ts(time.Now().UTC()), id).
		Scan(&user.ID, &user.DisplayName, &user.AvatarConfig, &user.ThemePreference, &user.PreferredLanguage, &created, &updated)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrUserNotFound
		}
		return nil, fmt.Errorf("storage: update user: %w", err)
	}
	user.CreatedAt, err = toTime(created)
	if err != nil {
		return nil, fmt.Errorf("storage: scan users.created_at: %w", err)
	}
	user.UpdatedAt, err = toTime(updated)
	if err != nil {
		return nil, fmt.Errorf("storage: scan users.updated_at: %w", err)
	}
	return &user, nil
}

// DeleteUser removes an internal account. Foreign key cascades remove the
// account's user_identities and refresh_tokens rows.
func (r *AccountRepository) DeleteUser(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("storage: delete user: %w", err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return domain.ErrUserNotFound
	}
	return nil
}

// FindIdentity loads the identity linking an external provider account to
// an internal account. It returns domain.ErrIdentityNotFound when the
// external identity is not linked.
func (r *AccountRepository) FindIdentity(ctx context.Context, provider, providerUserID string) (*domain.UserIdentity, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, err
	}
	row := r.db.QueryRowContext(ctx,
		`SELECT id, user_id, provider, provider_user_id, created_at
		 FROM user_identities WHERE provider = ? AND provider_user_id = ?`,
		provider, providerUserID)
	identity, err := scanIdentity(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrIdentityNotFound
		}
		return nil, err
	}
	return identity, nil
}

// FindUserIdentity loads one account's link for a provider.
func (r *AccountRepository) FindUserIdentity(ctx context.Context, userID string, provider string) (*domain.UserIdentity, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, err
	}
	row := r.db.QueryRowContext(ctx,
		`SELECT id, user_id, provider, provider_user_id, created_at
		 FROM user_identities WHERE user_id = ? AND provider = ?`,
		userID, provider)
	identity, err := scanIdentity(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrIdentityNotFound
		}
		return nil, err
	}
	return identity, nil
}

// ListIdentities returns every provider identity linked to an account,
// ordered by provider for deterministic output.
func (r *AccountRepository) ListIdentities(ctx context.Context, userID string) ([]domain.UserIdentity, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, user_id, provider, provider_user_id, created_at
		 FROM user_identities WHERE user_id = ? ORDER BY provider`, userID)
	if err != nil {
		return nil, fmt.Errorf("storage: list identities: %w", err)
	}
	defer rows.Close()
	identities := make([]domain.UserIdentity, 0, 2)
	for rows.Next() {
		identity, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		identities = append(identities, *identity)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate identities: %w", err)
	}
	return identities, nil
}

// AddIdentity links an external provider identity to an account. The
// database UNIQUE constraints guarantee at most one account per external
// identity and at most one link per provider per account; violations are
// reported as domain.ErrConflict.
func (r *AccountRepository) AddIdentity(ctx context.Context, userID string, provider, providerUserID string) error {
	if err := domain.ValidateProvider(provider); err != nil {
		return err
	}
	if providerUserID == "" {
		return fmt.Errorf("storage: provider user ID must not be empty")
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id, created_at)
		 VALUES (?, ?, ?, ?)`,
		userID, provider, providerUserID, ts(time.Now().UTC()))
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrConflict
		}
		return fmt.Errorf("storage: add identity: %w", err)
	}
	return nil
}

// RemoveIdentity unlinks one provider identity from an account. The
// "never orphan an account" policy (refusing to remove the last identity)
// is enforced by the auth layer, which counts the remaining identities.
func (r *AccountRepository) RemoveIdentity(ctx context.Context, userID string, provider string) error {
	if err := domain.ValidateProvider(provider); err != nil {
		return err
	}
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM user_identities WHERE user_id = ? AND provider = ?`, userID, provider)
	if err != nil {
		return fmt.Errorf("storage: remove identity: %w", err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return domain.ErrIdentityNotFound
	}
	return nil
}

// CreateRefreshToken stores the SHA-256 hash of a new opaque refresh token
// for an account. The plaintext token is never persisted.
func (r *AccountRepository) CreateRefreshToken(ctx context.Context, userID string, tokenHash string, expiresAt time.Time) error {
	if tokenHash == "" {
		return fmt.Errorf("storage: refresh token hash must not be empty")
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, expires_at, created_at)
		 VALUES (?, ?, ?, ?)`,
		userID, tokenHash, ts(expiresAt), ts(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("storage: create refresh token: %w", err)
	}
	return nil
}

// ConsumeRefreshToken atomically validates and revokes a refresh token:
// the row must exist, be unrevoked, and be unexpired. It returns the
// owning account ID and marks the row revoked in a single statement, so a
// replayed token always fails. Unknown, revoked, or expired tokens are
// reported as domain.ErrTokenInvalid.
func (r *AccountRepository) ConsumeRefreshToken(ctx context.Context, tokenHash string, now time.Time) (string, error) {
	var userID string
	err := r.db.QueryRowContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ?
		 WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?
		 RETURNING user_id`,
		ts(now), tokenHash, ts(now)).Scan(&userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", domain.ErrTokenInvalid
		}
		return "", fmt.Errorf("storage: consume refresh token: %w", err)
	}
	return userID, nil
}

// RevokeRefreshToken revokes a refresh token. Revoking an already revoked
// or unknown token is a no-op, which keeps logout idempotent.
func (r *AccountRepository) RevokeRefreshToken(ctx context.Context, tokenHash string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = ?
		 WHERE token_hash = ? AND revoked_at IS NULL`,
		ts(time.Now().UTC()), tokenHash)
	if err != nil {
		return fmt.Errorf("storage: revoke refresh token: %w", err)
	}
	return nil
}

// scanUser reads a single users row into a domain.User.
func scanUser(row scanner) (*domain.User, error) {
	var (
		user    domain.User
		created any
		updated any
	)
	err := row.Scan(&user.ID, &user.DisplayName, &user.AvatarConfig,
		&user.ThemePreference, &user.PreferredLanguage, &created, &updated)
	if err != nil {
		return nil, err
	}
	user.CreatedAt, err = toTime(created)
	if err != nil {
		return nil, fmt.Errorf("storage: scan users.created_at: %w", err)
	}
	user.UpdatedAt, err = toTime(updated)
	if err != nil {
		return nil, fmt.Errorf("storage: scan users.updated_at: %w", err)
	}
	return &user, nil
}

// scanIdentity reads a single user_identities row.
func scanIdentity(row scanner) (*domain.UserIdentity, error) {
	var (
		identity domain.UserIdentity
		created  any
	)
	err := row.Scan(&identity.ID, &identity.UserID, &identity.Provider,
		&identity.ProviderUserID, &created)
	if err != nil {
		return nil, err
	}
	identity.CreatedAt, err = toTime(created)
	if err != nil {
		return nil, fmt.Errorf("storage: scan user_identities.created_at: %w", err)
	}
	return &identity, nil
}
