package storage

import (
	"context"
	"path/filepath"
	"testing"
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
	// schema (migration 003 runs right after 002 on this path).
	var (
		userID       int64
		displayName  string
		avatarConfig string
	)
	err := db.QueryRow(`SELECT id, display_name, avatar_config FROM users WHERE id = 1`).
		Scan(&userID, &displayName, &avatarConfig)
	if err != nil {
		t.Fatalf("query migrated user: %v", err)
	}
	if displayName != "Legacy User" {
		t.Errorf("display_name = %q, want %q", displayName, "Legacy User")
	}
	if avatarConfig != `{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}` {
		t.Errorf("avatar_config = %q, want the default catalog configuration", avatarConfig)
	}
	// The legacy provider identity must have become a user_identities row.
	var identityProvider, identitySubject string
	err = db.QueryRow(`SELECT provider, provider_user_id FROM user_identities WHERE user_id = 1`).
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
		`INSERT INTO servers (owner_id, name, base_url) VALUES (1, 'Test Server', 'https://play.example.com')`); err != nil {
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
	var displayName, avatarConfig, theme, language string
	if err := db.QueryRow(`SELECT display_name, avatar_config, theme_preference, preferred_language FROM users WHERE id = 2`).
		Scan(&displayName, &avatarConfig, &theme, &language); err != nil {
		t.Fatalf("query legacy user 2: %v", err)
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
	var provider, providerUserID string
	if err := db.QueryRow(`SELECT provider, provider_user_id FROM user_identities WHERE user_id = 1`).
		Scan(&provider, &providerUserID); err != nil {
		t.Fatalf("query migrated identity: %v", err)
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
	if count != 5 {
		t.Errorf("schema_migrations rows after repeated Migrate() = %d, want 5 (one per migration)", count)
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
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (display_name, avatar_config) VALUES ('Prefs', '{}')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	var theme, language string
	if err := db.QueryRow(`SELECT theme_preference, preferred_language FROM users WHERE id = 1`).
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
		`UPDATE users SET theme_preference = 'neon' WHERE id = 1`); err == nil {
		t.Errorf("invalid theme_preference update succeeded, want CHECK violation")
	}
	// Languages are NOT constrained in SQL: the i18n registry is
	// extensible and validates at the application layer.
	if _, err := db.ExecContext(ctx,
		`UPDATE users SET preferred_language = 'pt' WHERE id = 1`); err != nil {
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

	// Insert a user and a server, then verify the value check constraint.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (display_name, avatar_config) VALUES ('Tester', '{}')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO servers (owner_id, name, base_url) VALUES (1, 'Test Server', 'https://play.example.com')`); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_votes (server_id, user_id, value) VALUES (1, 1, 1)`); err != nil {
		t.Fatalf("insert valid vote: %v", err)
	}
	// Duplicate vote for the same user must violate the primary key.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_votes (server_id, user_id, value) VALUES (1, 1, -1)`); err == nil {
		t.Errorf("duplicate vote insert succeeded, want primary key violation")
	}
	// Out-of-range vote value must violate the check constraint.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_votes (server_id, user_id, value) VALUES (1, 2, 0)`); err == nil {
		t.Errorf("vote value 0 insert succeeded, want check constraint violation")
	}
}

func TestIdentityUniqueConstraints(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (1, 'A', '{}'), (2, 'B', '{}')`); err != nil {
		t.Fatalf("insert users: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (1, 'discord', 'abc')`); err != nil {
		t.Fatalf("insert identity: %v", err)
	}
	// An external identity belongs to at most one account, ever.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (2, 'discord', 'abc')`); err == nil {
		t.Errorf("duplicate (provider, provider_user_id) link succeeded, want unique violation")
	}
	// An account links at most one identity per provider.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (1, 'discord', 'xyz')`); err == nil {
		t.Errorf("second discord link for user 1 succeeded, want unique violation")
	}
	// The same provider ID under a different provider is allowed.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO user_identities (user_id, provider, provider_user_id) VALUES (1, 'google', 'abc')`); err != nil {
		t.Errorf("cross-provider link of same ID: %v", err)
	}
}

func TestRefreshTokenHashUnique(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (1, 'A', '{}')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (1, 'hash-1', '2030-01-01T00:00:00.000Z')`); err != nil {
		t.Fatalf("insert refresh token: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (1, 'hash-1', '2030-01-01T00:00:00.000Z')`); err == nil {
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
