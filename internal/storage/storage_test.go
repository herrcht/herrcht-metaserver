package storage

import (
	"context"
	"path/filepath"
	"testing"
)

// expectedTables lists the tables created by migration 001 on every driver.
var expectedTables = []string{
	"users",
	"sessions",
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
	// Migration 001 must be recorded exactly once.
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 1`).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if count != 1 {
		t.Errorf("schema_migrations rows for version 1 = %d, want 1", count)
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
	if count != 1 {
		t.Errorf("schema_migrations rows after repeated Migrate() = %d, want 1", count)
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
		`INSERT INTO users (provider, subject_id, display_name) VALUES ('google', 'subject-1', 'Tester')`); err != nil {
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

func TestUserUniqueProviderSubject(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (provider, subject_id, display_name) VALUES ('discord', 'abc', 'A')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (provider, subject_id, display_name) VALUES ('discord', 'abc', 'B')`); err == nil {
		t.Errorf("duplicate (provider, subject_id) insert succeeded, want unique violation")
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
