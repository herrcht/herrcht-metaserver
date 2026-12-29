package storage

import (
	"context"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// expectedTables lists the tables present after all migrations on every
// driver. The `sessions` table was removed by migration 002 (stateless
// auth), and migration 003 restructured `users` into internal accounts
// with separate user_identities and refresh_tokens tables.
var expectedTables = []string{
	"users",
	"user_identities",
	"refresh_tokens",
	"servers",
	"server_votes",
	"server_comments",
}

func openTestDB(t *testing.T) *DB {
	t.Helper()
	ctx := context.Background()
	db, err := Open(ctx, DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestOpenAppliesMigrations(t *testing.T) {
	db := openTestDB(t)
	for _, table := range append(expectedTables, "schema_migrations") {
		if !tableExists(t, db, table) {
			t.Errorf("table %q was not created by migrations", table)
		}
	}
	// Migration 002 must be recorded exactly once.
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 2`).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if count != 1 {
		t.Errorf("schema_migrations rows for version 2 = %d, want 1", count)
	}
}

func TestSessionsTableRemoved(t *testing.T) {
	db := openTestDB(t)
	if tableExists(t, db, "sessions") {
		t.Errorf("sessions table still exists after migrations; stateless auth requires its removal")
	}
}

func TestUsersSchemaMinimal(t *testing.T) {
	db := openTestDB(t)
	columns := userColumns(t, db)
	wantColumns := map[string]bool{
		"id": true, "display_name": true, "avatar_config": true,
		"theme_preference": true, "preferred_language": true,
		"created_at": true, "updated_at": true,
	}
	for name := range columns {
		if !wantColumns[name] {
			t.Errorf("unexpected users column %q (no provider columns, admin flags, emails, or tokens allowed)", name)
		}
		delete(wantColumns, name)
	}
	for name := range wantColumns {
		t.Errorf("users column %q is missing", name)
	}
	// External identities and avatar URLs must not live on users anymore.
	if columns["provider"] || columns["provider_user_id"] || columns["avatar_url"] {
		t.Errorf("users still carries provider/avatar_url columns; migration 003 must move them out")
	}
}

// userColumns returns the set of column names of the users table.
func userColumns(t *testing.T, db *DB) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM pragma_table_info('users')`)
	if err != nil {
		t.Fatalf("pragma_table_info(users): %v", err)
	}
	defer rows.Close()
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
	return columns
}

func TestMigrateFromLegacySchema(t *testing.T) {
	// Simulate a database created before migration 002: the legacy users
	// table (subject_id, is_admin, non-null avatar_url), the sessions
	// table, and version 1 recorded in schema_migrations.
	db := openTestDB(t)
	ctx := context.Background()

	// Drop the tables migration 002 expects to transform and recreate
	// them in their legacy shape. The 003 tables are dropped as well so
	// migrations 002 and 003 replay cleanly.
	if _, err := db.ExecContext(ctx, `DROP TABLE refresh_tokens`); err != nil {
		t.Fatalf("drop refresh_tokens: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE user_identities`); err != nil {
		t.Fatalf("drop user_identities: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE server_comments`); err != nil {
		t.Fatalf("drop server_comments: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE server_votes`); err != nil {
		t.Fatalf("drop server_votes: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE servers`); err != nil {
		t.Fatalf("drop servers: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE users`); err != nil {
		t.Fatalf("drop users: %v", err)
	}
	// Versions 2, 3, and 4 must be replayed: the database is rewound to
	// the pre-002 state.
	if _, err := db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version >= 2`); err != nil {
		t.Fatalf("delete migration records: %v", err)
	}
	legacy := `
		CREATE TABLE users (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			provider     TEXT NOT NULL CHECK (provider IN ('google', 'discord')),
			subject_id   TEXT NOT NULL,
			display_name TEXT NOT NULL DEFAULT '',
			avatar_url   TEXT NOT NULL DEFAULT '',
			is_admin     INTEGER NOT NULL DEFAULT 0,
			created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
			UNIQUE (provider, subject_id)
		);
		CREATE TABLE sessions (
			id         TEXT PRIMARY KEY,
			user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
		);
		CREATE TABLE servers (
			id                INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_id          INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			name              TEXT NOT NULL,
			base_url          TEXT NOT NULL,
			region            TEXT NOT NULL DEFAULT '',
			languages_json    TEXT NOT NULL DEFAULT '[]',
			descriptions_json TEXT NOT NULL DEFAULT '{}',
			tags_json         TEXT NOT NULL DEFAULT '[]',
			official          INTEGER NOT NULL DEFAULT 0,
			created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
			updated_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
		);
		CREATE TABLE server_votes (
			server_id  INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
			user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			value      INTEGER NOT NULL CHECK (value IN (-1, 1)),
			updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
			PRIMARY KEY (server_id, user_id)
		);
		CREATE TABLE server_comments (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id  INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
			user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			body       TEXT NOT NULL,
			deleted_at TEXT,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
		);
		INSERT INTO users (provider, subject_id, display_name, avatar_url, is_admin)
		    VALUES ('google', 'legacy-subject', 'Legacy User', '', 1);
		INSERT INTO sessions (id, user_id, expires_at) VALUES ('sess-1', 1, '2026-01-01T00:00:00Z');
	`
	if _, err := db.ExecContext(ctx, legacy); err != nil {
		t.Fatalf("create legacy schema: %v", err)
	}

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() from legacy schema returned error: %v", err)
	}

	if tableExists(t, db, "sessions") {
		t.Errorf("sessions table survived migration 002")
	}
	// The legacy row must have been migrated onto the internal-account
	// schema (migration 003 runs right after 002 on this path), and then
	// remapped to a UUID by migration 006.
	var (
		userID       string
		displayName  string
		avatarConfig string
	)
	err := db.QueryRow(`SELECT id, display_name, avatar_config FROM users WHERE display_name = 'Legacy User'`).
		Scan(&userID, &displayName, &avatarConfig)
	if err != nil {
		t.Fatalf("query migrated user: %v", err)
	}
	if !domain.IsValidUserID(userID) {
		t.Errorf("migrated user id = %q, want UUIDv4", userID)
	}
	if displayName != "Legacy User" {
		t.Errorf("display_name = %q, want %q", displayName, "Legacy User")
	}
	if avatarConfig != `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}` {
		t.Errorf("avatar_config = %q, want the default catalog configuration", avatarConfig)
	}
	// The legacy provider identity must have become a user_identities row.
	var identityProvider, identitySubject string
	err = db.QueryRow(`SELECT provider, provider_user_id FROM user_identities WHERE user_id = ?`, userID).
		Scan(&identityProvider, &identitySubject)
	if err != nil {
		t.Fatalf("query migrated identity: %v", err)
	}
	if identityProvider != "google" || identitySubject != "legacy-subject" {
		t.Errorf("identity = (%q, %q), want (google, legacy-subject)", identityProvider, identitySubject)
	}
	// The is_admin column must be gone.
	if userColumns(t, db)["is_admin"] {
		t.Errorf("is_admin column survived migration 002; RBAC is out of scope")
	}
	// Foreign keys must still work against the rebuilt users table.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO servers (owner_id, name, base_url) VALUES (?, 'Test Server', 'https://play.example.com')`, userID); err != nil {
		t.Errorf("insert server after migration: %v", err)
	}
}

func TestMigrateFromStatelessAuthSchema(t *testing.T) {
	// Simulate a database created before migrations 003 and 004: the
	// stateless-auth users table (provider, provider_user_id,
	// display_name, avatar_url), no user_identities/refresh_tokens tables,
	// and only version 2 recorded in schema_migrations.
	db := openTestDB(t)
	ctx := context.Background()

	if _, err := db.ExecContext(ctx, `DROP TABLE refresh_tokens`); err != nil {
		t.Fatalf("drop refresh_tokens: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE user_identities`); err != nil {
		t.Fatalf("drop user_identities: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE users`); err != nil {
		t.Fatalf("drop users: %v", err)
	}
	// Versions 3 and 4 must be replayed: the database is rewound to the
	// post-002 state (version 2 stays recorded because the recreated users
	// table already has its shape).
	if _, err := db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version >= 3`); err != nil {
		t.Fatalf("delete migration records: %v", err)
	}
	legacy := `
		CREATE TABLE users (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			provider         TEXT NOT NULL CHECK (provider IN ('google', 'discord')),
			provider_user_id TEXT NOT NULL,
			display_name     TEXT NOT NULL DEFAULT '',
			avatar_url       TEXT,
			created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
			updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
			UNIQUE (provider, provider_user_id)
		);
		INSERT INTO users (provider, provider_user_id, display_name, avatar_url)
		    VALUES ('google', 'stateless-sub-1', 'Ada Lovelace', 'https://example.com/avatar.png');
		INSERT INTO users (provider, provider_user_id, display_name, avatar_url)
		    VALUES ('discord', 'stateless-sub-2', '', NULL);
	`
	if _, err := db.ExecContext(ctx, legacy); err != nil {
		t.Fatalf("create legacy schema: %v", err)
	}

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() from stateless-auth schema returned error: %v", err)
	}

	// Both legacy rows survive with normalized display names and a valid
	// default avatar configuration.
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 2 {
		t.Fatalf("users = %d, want 2", count)
	}
	var explorerID, displayName, avatarConfig, theme, language string
	if err := db.QueryRow(`SELECT id, display_name, avatar_config, theme_preference, preferred_language FROM users WHERE display_name = 'Explorer'`).
		Scan(&explorerID, &displayName, &avatarConfig, &theme, &language); err != nil {
		t.Fatalf("query legacy user with empty name: %v", err)
	}
	if !domain.IsValidUserID(explorerID) {
		t.Errorf("migrated explorer id = %q, want UUIDv4", explorerID)
	}
	if displayName != "Explorer" {
		t.Errorf("empty legacy display_name = %q, want the %q fallback", displayName, "Explorer")
	}
	if avatarConfig != `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}` {
		t.Errorf("avatar_config = %q, want the default catalog configuration", avatarConfig)
	}
	// Migration 004 backfills the preference defaults onto migrated rows.
	if theme != "system" || language != "en" {
		t.Errorf("migrated preferences = (%q, %q), want (system, en)", theme, language)
	}
	// The provider columns are gone from users.
	if userColumns(t, db)["provider"] || userColumns(t, db)["avatar_url"] {
		t.Errorf("users still carries provider/avatar_url columns after migration 003")
	}
	// Each legacy user maps to exactly one identity row.
	var identityCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM user_identities`).Scan(&identityCount); err != nil {
		t.Fatalf("count identities: %v", err)
	}
	if identityCount != 2 {
		t.Errorf("user_identities = %d, want 2 (one per legacy user)", identityCount)
	}
	var adaID, provider, providerUserID string
	if err := db.QueryRow(`SELECT u.id, ui.provider, ui.provider_user_id
		FROM users u JOIN user_identities ui ON ui.user_id = u.id
		WHERE u.display_name = 'Ada Lovelace'`).
		Scan(&adaID, &provider, &providerUserID); err != nil {
		t.Fatalf("query migrated identity: %v", err)
	}
	if !domain.IsValidUserID(adaID) {
		t.Errorf("migrated Ada id = %q, want UUIDv4", adaID)
	}
	if provider != "google" || providerUserID != "stateless-sub-1" {
		t.Errorf("identity = (%q, %q), want (google, stateless-sub-1)", provider, providerUserID)
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	for i := range 3 {
		if err := db.Migrate(ctx); err != nil {
			t.Fatalf("Migrate() call %d returned error: %v", i+1, err)
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if count != 6 {
		t.Errorf("schema_migrations rows after repeated Migrate() = %d, want 6 (one per migration)", count)
	}
}

func TestUserPreferenceColumns(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	// Migration 004 adds the preference columns with defaults.
	columns := userColumns(t, db)
	if !columns["theme_preference"] || !columns["preferred_language"] {
		t.Fatalf("users table is missing preference columns: %v", columns)
	}

	// A user inserted without preferences gets the defaults, and existing
	// rows are backfilled by the column defaults.
	userID := domain.NewUserID()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (?, 'Prefs', '{}')`, userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	var theme, language string
	if err := db.QueryRow(`SELECT theme_preference, preferred_language FROM users WHERE id = ?`, userID).
		Scan(&theme, &language); err != nil {
		t.Fatalf("query preferences: %v", err)
	}
	if theme != "system" {
		t.Errorf("theme_preference = %q, want the %q default", theme, "system")
	}
	if language != "en" {
		t.Errorf("preferred_language = %q, want the %q default", language, "en")
	}

	// The theme CHECK constraint rejects unknown modes.
	if _, err := db.ExecContext(ctx,
		`UPDATE users SET theme_preference = 'neon' WHERE id = ?`, userID); err == nil {
		t.Errorf("invalid theme_preference update succeeded, want CHECK violation")
	}
	// Languages are NOT constrained in SQL: the i18n registry is
	// extensible and validates at the application layer.
	if _, err := db.ExecContext(ctx,
		`UPDATE users SET preferred_language = 'pt' WHERE id = ?`, userID); err != nil {
		t.Errorf("preferred_language update to pt: %v", err)
	}
}

func TestPingReadiness(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.Ping(ctx); err != nil {
		t.Errorf("Ping() = %v, want nil", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}
	if err := db.Ping(ctx); err == nil {
		t.Errorf("Ping() after Close() = nil, want error")
	}
}

func TestOpenSQLiteFileCreatesParentDir(t *testing.T) {
	ctx := context.Background()
	dsn := filepath.Join(t.TempDir(), "nested", "dir", "metaserver.db")
	db, err := Open(ctx, DriverSQLite, dsn)
	if err != nil {
		t.Fatalf("Open(%q) returned error: %v", dsn, err)
	}
	defer db.Close()
	if !tableExists(t, db, "servers") {
		t.Errorf("servers table missing after file-based Open()")
	}
}

func TestOpenUnsupportedDriver(t *testing.T) {
	if _, err := Open(context.Background(), "mysql", "ignored"); err == nil {
		t.Errorf("Open(mysql) = nil, want error")
	}
}

func TestOpenUnknownVersionMigrationFails(t *testing.T) {
	// A migration with a broken statement must fail and leave the version
	// unrecorded so a fixed migration can be applied later.
	db := openTestDB(t)
	ctx := context.Background()
	err := db.applyMigration(ctx, 999, `CREATE TABLE broken (id INTEGER; THIS IS NOT SQL`)
	if err == nil {
		t.Fatalf("applyMigration(invalid SQL) = nil, want error")
	}
	if tableExists(t, db, "broken") {
		t.Errorf("broken table exists after failed migration; transaction was not rolled back")
	}
}

func TestSplitStatements(t *testing.T) {
	script := `-- leading comment
CREATE TABLE a (id INTEGER);

-- another comment
CREATE TABLE b (id INTEGER);`
	statements := splitStatements(script)
	if len(statements) != 2 {
		t.Fatalf("splitStatements() = %d statements, want 2: %v", len(statements), statements)
	}
}

func TestVoteValueCheckConstraint(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	// Insert two users and a server, then verify the value check constraint.
	userA, userB := domain.NewUserID(), domain.NewUserID()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (?, 'Tester', '{}'), (?, 'Other', '{}')`, userA, userB); err != nil {
		t.Fatalf("insert users: %v", err)
	}
	var serverID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (owner_id, name, base_url) VALUES (?, 'Test Server', 'https://play.example.com') RETURNING id`, userA).Scan(&serverID); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_votes (server_id, user_id, value) VALUES (?, ?, 1)`, serverID, userA); err != nil {
		t.Fatalf("insert valid vote: %v", err)
	}
	// Duplicate vote for the same user must violate the primary key.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_votes (server_id, user_id, value) VALUES (?, ?, -1)`, serverID, userA); err == nil {
		t.Errorf("duplicate vote insert succeeded, want primary key violation")
	}
	// Out-of-range vote value must violate the check constraint.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_votes (server_id, user_id, value) VALUES (?, ?, 0)`, serverID, userB); err == nil {
		t.Errorf("vote value 0 insert succeeded, want check constraint violation")
	}
}

func TestIdentityUniqueConstraints(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userA, userB := domain.NewUserID(), domain.NewUserID()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (?, 'A', '{}'), (?, 'B', '{}')`, userA, userB); err != nil {
		t.Fatalf("insert users: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (?, 'discord', 'abc')`, userA); err != nil {
		t.Fatalf("insert identity: %v", err)
	}
	// An external identity belongs to at most one account, ever.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (?, 'discord', 'abc')`, userB); err == nil {
		t.Errorf("duplicate (provider, provider_user_id) link succeeded, want unique violation")
	}
	// An account links at most one identity per provider.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (?, 'discord', 'xyz')`, userA); err == nil {
		t.Errorf("second discord link for user A succeeded, want unique violation")
	}
	// The same provider ID under a different provider is allowed.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (?, 'google', 'abc')`, userA); err != nil {
		t.Errorf("cross-provider link of same ID: %v", err)
	}
}

func TestRefreshTokenHashUnique(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	userID := domain.NewUserID()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (?, 'A', '{}')`, userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, 'hash-1', '2030-01-01T00:00:00.000Z')`, userID); err != nil {
		t.Fatalf("insert refresh token: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, 'hash-1', '2030-01-01T00:00:00.000Z')`, userID); err == nil {
		t.Errorf("duplicate token_hash insert succeeded, want unique violation")
	}
}

// tableExists reports whether the given table is present in the database.
func tableExists(t *testing.T, db *DB, name string) bool {
	t.Helper()
	var query string
	switch db.driver {
	case DriverPostgres:
		query = `SELECT COUNT(*) FROM pg_tables WHERE tablename = $1`
	default:
		query = `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`
	}
	var count int
	if err := db.QueryRow(query, name).Scan(&count); err != nil {
		t.Fatalf("tableExists(%q): %v", name, err)
	}
	return count > 0
}

// TestMigrate006PreservesAccountsAndContent rewinds a fresh database to
// schema version 5, seeds rows in every table that references users, and
// verifies that migration 006 assigns UUIDv4 identifiers while preserving
// every foreign-key relationship and cascade.
func TestMigrate006PreservesAccountsAndContent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	// Remove every schema object created from version 6 onward and rewind
	// the bookkeeping table to version 5 so Migrate replays only 006.
	for _, table := range []string{
		"server_comments", "server_votes", "servers", "user_roles",
		"refresh_tokens", "user_identities", "users",
		"role_permissions", "roles", "permissions",
	} {
		if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS `+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatalf("clear migrations: %v", err)
	}

	// Apply migrations 1 through 5 only.
	fsys, driver := db.migrationsFS()
	entries, err := fs.ReadDir(fsys, "migrations/"+driver)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	migrations, err := parseMigrations(entries)
	if err != nil {
		t.Fatalf("parse migrations: %v", err)
	}
	if err := db.ensureMigrationsTable(ctx); err != nil {
		t.Fatalf("ensure migrations table: %v", err)
	}
	for _, m := range migrations {
		if m.version > 5 {
			continue
		}
		data, err := fs.ReadFile(fsys, path.Join("migrations", driver, m.name))
		if err != nil {
			t.Fatalf("read %s: %v", m.name, err)
		}
		if err := db.applyMigration(ctx, m.version, string(data)); err != nil {
			t.Fatalf("apply %s: %v", m.name, err)
		}
	}

	seed := `
		INSERT INTO users (id, display_name, avatar_config, theme_preference, preferred_language, created_at, updated_at) VALUES
			(1, 'Ada', '{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal","skin":"sand"}', 'dark', 'pt', '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z'),
			(2, 'Grace', '{"background":"ocean","head":"hex","eyes":"dots","mouth":"grin","headgear":"crown","accent":"rose","skin":"honey"}', 'system', 'en', '2026-01-03T00:00:00.000Z', '2026-01-04T00:00:00.000Z');
		INSERT INTO user_identities (id, user_id, provider, provider_user_id, created_at) VALUES
			(1, 1, 'google', 'google-ada', '2026-01-01T00:00:00.000Z'),
			(2, 2, 'discord', 'discord-grace', '2026-01-03T00:00:00.000Z');
		INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at) VALUES
			(1, 1, 'hash-ada', '2030-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
			(2, 2, 'hash-grace', '2030-01-01T00:00:00.000Z', '2026-01-03T00:00:00.000Z');
		INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at) VALUES
			(1, 1, NULL, '2026-01-01T00:00:00.000Z'),
			(2, 3, 1, '2026-01-03T00:00:00.000Z');
		INSERT INTO servers (id, owner_id, name, base_url, created_at, updated_at) VALUES
			(1, 1, 'Ada Server', 'https://ada.example.com', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z'),
			(2, 2, 'Grace Server', 'https://grace.example.com', '2026-01-03T00:00:00.000Z', '2026-01-03T00:00:00.000Z');
		INSERT INTO server_votes (server_id, user_id, value, updated_at) VALUES
			(1, 2, 1, '2026-01-04T00:00:00.000Z'),
			(2, 1, -1, '2026-01-04T00:00:00.000Z');
		INSERT INTO server_comments (id, server_id, user_id, body, created_at) VALUES
			(1, 1, 2, 'Nice server', '2026-01-04T00:00:00.000Z');
	`
	if _, err := db.ExecContext(ctx, seed); err != nil {
		t.Fatalf("seed version-5 data: %v", err)
	}

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() to version 6 returned error: %v", err)
	}

	var adaID, graceID string
	if err := db.QueryRow(`SELECT id FROM users WHERE display_name = 'Ada'`).Scan(&adaID); err != nil {
		t.Fatalf("query Ada id: %v", err)
	}
	if err := db.QueryRow(`SELECT id FROM users WHERE display_name = 'Grace'`).Scan(&graceID); err != nil {
		t.Fatalf("query Grace id: %v", err)
	}
	uuidRE := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for name, id := range map[string]string{"Ada": adaID, "Grace": graceID} {
		if !uuidRE.MatchString(id) {
			t.Errorf("%s id = %q, want a canonical lowercase UUIDv4", name, id)
		}
	}
	if adaID == graceID {
		t.Fatalf("migrated users share id %q", adaID)
	}

	// Preferences and timestamps survive.
	var theme, lang string
	if err := db.QueryRow(`SELECT theme_preference, preferred_language FROM users WHERE id = ?`, adaID).Scan(&theme, &lang); err != nil {
		t.Fatalf("query migrated preferences: %v", err)
	}
	if theme != "dark" || lang != "pt" {
		t.Errorf("preferences = (%q, %q), want (dark, pt)", theme, lang)
	}

	checks := []struct {
		label string
		query string
		args  []any
	}{
		{"identity Ada", `SELECT COUNT(*) FROM user_identities WHERE user_id = ? AND provider = 'google' AND provider_user_id = 'google-ada'`, []any{adaID}},
		{"identity Grace", `SELECT COUNT(*) FROM user_identities WHERE user_id = ? AND provider = 'discord' AND provider_user_id = 'discord-grace'`, []any{graceID}},
		{"refresh token Ada", `SELECT COUNT(*) FROM refresh_tokens WHERE user_id = ? AND token_hash = 'hash-ada'`, []any{adaID}},
		{"grace roles and assigned_by", `SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = 3 AND assigned_by = ?`, []any{graceID, adaID}},
		{"ada user role", `SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = 1`, []any{adaID}},
		{"servers", `SELECT COUNT(*) FROM servers WHERE owner_id = ? AND name = 'Ada Server'`, []any{adaID}},
		{"grace server", `SELECT COUNT(*) FROM servers WHERE owner_id = ? AND name = 'Grace Server'`, []any{graceID}},
		{"votes", `SELECT COUNT(*) FROM server_votes WHERE server_id = 1 AND user_id = ? AND value = 1`, []any{graceID}},
		{"comments", `SELECT COUNT(*) FROM server_comments WHERE server_id = 1 AND user_id = ? AND body = 'Nice server'`, []any{graceID}},
	}
	for _, check := range checks {
		var count int
		if err := db.QueryRow(check.query, check.args...).Scan(&count); err != nil {
			t.Errorf("%s: %v", check.label, err)
			continue
		}
		if count != 1 {
			t.Errorf("%s = %d rows, want 1", check.label, count)
		}
	}

	// Foreign keys and cascades are active on the rebuilt tables.
	if _, err := db.ExecContext(ctx, `INSERT INTO servers (owner_id, name, base_url) VALUES ('not-a-uuid', 'Bad', 'https://bad.example.com')`); err == nil {
		t.Errorf("server with invalid owner UUID insert succeeded, want foreign-key failure")
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, graceID); err != nil {
		t.Fatalf("delete Grace: %v", err)
	}
	for _, table := range []string{"user_identities", "refresh_tokens", "user_roles", "servers", "server_votes", "server_comments"} {
		var count int
		query := `SELECT COUNT(*) FROM ` + table
		if table == "servers" || table == "user_identities" || table == "refresh_tokens" || table == "user_roles" {
			query += ` WHERE ` + map[string]string{
				"servers": "owner_id", "user_identities": "user_id",
				"refresh_tokens": "user_id", "user_roles": "user_id",
			}[table] + ` = ?`
			if err := db.QueryRow(query, graceID).Scan(&count); err != nil {
				t.Errorf("count %s after delete: %v", table, err)
				continue
			}
		} else if table == "server_votes" {
			if err := db.QueryRow(`SELECT COUNT(*) FROM server_votes WHERE user_id = ?`, graceID).Scan(&count); err != nil {
				t.Errorf("count votes after delete: %v", err)
				continue
			}
		} else {
			if err := db.QueryRow(`SELECT COUNT(*) FROM server_comments WHERE user_id = ?`, graceID).Scan(&count); err != nil {
				t.Errorf("count comments after delete: %v", err)
				continue
			}
		}
		if count != 0 {
			t.Errorf("%s still has %d rows referencing deleted user", table, count)
		}
	}
	// The remaining server owned by Ada survives and its assigned_by
	// reference on Grace's role assignment was removed with Grace.
	var adaServers int
	if err := db.QueryRow(`SELECT COUNT(*) FROM servers WHERE owner_id = ?`, adaID).Scan(&adaServers); err != nil {
		t.Fatalf("count Ada servers: %v", err)
	}
	if adaServers != 1 {
		t.Errorf("Ada servers after Grace deletion = %d, want 1", adaServers)
	}
}

// resetToSchemaVersion drops every migrated table and replays migrations
// up to and including target version, leaving a clean database at that
// historical schema for upgrade tests.
func resetToSchemaVersion(t *testing.T, db *DB, target int) {
	t.Helper()
	ctx := context.Background()
	for _, table := range []string{
		"server_comments", "server_votes", "servers", "user_roles",
		"refresh_tokens", "user_identities", "users",
		"role_permissions", "roles", "permissions",
	} {
		if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS `+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatalf("clear migrations: %v", err)
	}
	fsys, driver := db.migrationsFS()
	entries, err := fs.ReadDir(fsys, "migrations/"+driver)
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	migrations, err := parseMigrations(entries)
	if err != nil {
		t.Fatalf("parse migrations: %v", err)
	}
	if err := db.ensureMigrationsTable(ctx); err != nil {
		t.Fatalf("ensure migrations table: %v", err)
	}
	for _, m := range migrations {
		if m.version > target {
			continue
		}
		data, err := fs.ReadFile(fsys, path.Join("migrations", driver, m.name))
		if err != nil {
			t.Fatalf("read %s: %v", m.name, err)
		}
		if err := db.applyMigration(ctx, m.version, string(data)); err != nil {
			t.Fatalf("apply %s: %v", m.name, err)
		}
	}
}
