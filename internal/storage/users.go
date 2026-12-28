package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// UserRepository persists the minimal stateless-auth user profile. No
// sessions, provider tokens, emails, or admin flags are stored.
type UserRepository struct {
	db *DB
}

// NewUserRepository builds a user repository on top of an open database.
func NewUserRepository(db *DB) *UserRepository {
	return &UserRepository{db: db}
}

// ErrUserNotFound is returned when no user matches the given identifier.
var ErrUserNotFound = errors.New("storage: user not found")

// timestampLayout is the SQLite-friendly RFC 3339 variant used by the
// migration defaults ("%Y-%m-%dT%H:%M:%fZ"). PostgreSQL accepts the same
// ISO 8601 text for TIMESTAMPTZ columns.
const timestampLayout = "2006-01-02T15:04:05.000Z"

// UpsertUser creates or updates the minimal profile for a provider identity.
// Matching is done on the UNIQUE(provider, provider_user_id) pair; on
// conflict the display name, avatar, and updated_at are refreshed while the
// internal ID and created_at are preserved.
func (r *UserRepository) UpsertUser(ctx context.Context, provider, providerUserID, displayName, avatarURL string) (*domain.User, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return nil, err
	}
	if providerUserID == "" {
		return nil, fmt.Errorf("storage: provider user ID must not be empty")
	}
	now := time.Now().UTC()
	// Empty avatars are stored as NULL (the column is nullable).
	var avatar any
	if avatarURL != "" {
		avatar = avatarURL
	}

	stmt := `
		INSERT INTO users (provider, provider_user_id, display_name, avatar_url, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (provider, provider_user_id) DO UPDATE SET
			display_name = excluded.display_name,
			avatar_url   = excluded.avatar_url,
			updated_at   = excluded.updated_at`
	if _, err := r.db.ExecContext(ctx, stmt,
		provider, providerUserID, displayName, avatar,
		now.Format(timestampLayout), now.Format(timestampLayout)); err != nil {
		return nil, fmt.Errorf("storage: upsert user: %w", err)
	}
	return r.getByProviderID(ctx, provider, providerUserID)
}

// GetByID loads a user by its internal ID.
func (r *UserRepository) GetByID(ctx context.Context, id int64) (*domain.User, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT id, provider, provider_user_id, display_name, avatar_url, created_at, updated_at
		 FROM users WHERE id = ?`, id)
	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return user, nil
}

// getByProviderID loads a user by its unique provider identity pair.
func (r *UserRepository) getByProviderID(ctx context.Context, provider, providerUserID string) (*domain.User, error) {
	row := r.db.QueryRowContext(ctx,
		`SELECT id, provider, provider_user_id, display_name, avatar_url, created_at, updated_at
		 FROM users WHERE provider = ? AND provider_user_id = ?`, provider, providerUserID)
	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return user, nil
}

// scanner abstracts *sql.Row for user scanning in tests.
type scanner interface {
	Scan(dest ...any) error
}

// scanUser reads a single users row into a domain.User. Timestamp columns
// are stored as TEXT (SQLite) or TIMESTAMPTZ (PostgreSQL), so both string
// and time.Time driver values are accepted.
func scanUser(row scanner) (*domain.User, error) {
	var (
		user    domain.User
		avatar  sql.NullString
		created any
		updated any
	)
	err := row.Scan(&user.ID, &user.Provider, &user.ProviderUserID,
		&user.DisplayName, &avatar, &created, &updated)
	if err != nil {
		return nil, err
	}
	user.AvatarURL = avatar.String
	createdAt, err := toTime(created)
	if err != nil {
		return nil, fmt.Errorf("storage: scan users.created_at: %w", err)
	}
	updatedAt, err := toTime(updated)
	if err != nil {
		return nil, fmt.Errorf("storage: scan users.updated_at: %w", err)
	}
	user.CreatedAt = createdAt
	user.UpdatedAt = updatedAt
	return &user, nil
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
