package storage

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed migrations/sqlite/*.sql
var sqliteMigrations embed.FS

//go:embed migrations/postgres/*.sql
var postgresMigrations embed.FS

// migrationFileRE matches migration file names such as "001_init.sql".
var migrationFileRE = regexp.MustCompile(`^(\d+)_.+\.sql$`)

// Migrate applies all pending migrations for the active driver. It is
// idempotent: migrations already recorded in the schema_migrations table
// are skipped, and every statement in a migration runs inside a
// transaction together with its version record.
func (db *DB) Migrate(ctx context.Context) error {
	fsys, driver := db.migrationsFS()
	entries, err := fs.ReadDir(fsys, "migrations/"+driver)
	if err != nil {
		return fmt.Errorf("storage: read migrations: %w", err)
	}

	migrations, err := parseMigrations(entries)
	if err != nil {
		return err
	}
	if len(migrations) == 0 {
		return fmt.Errorf("storage: no migrations found for driver %q", driver)
	}

	if err := db.ensureMigrationsTable(ctx); err != nil {
		return err
	}
	applied, err := db.appliedVersions(ctx)
	if err != nil {
		return err
	}

	for _, m := range migrations {
		if applied[m.version] {
			continue
		}
		content, err := fs.ReadFile(fsys, path.Join("migrations", driver, m.name))
		if err != nil {
			return fmt.Errorf("storage: read migration %s: %w", m.name, err)
		}
		if err := db.applyMigration(ctx, m.version, string(content)); err != nil {
			return fmt.Errorf("storage: apply migration %s: %w", m.name, err)
		}
	}
	return nil
}

// migrationsFS returns the embedded migration filesystem and directory name
// for the active driver.
func (db *DB) migrationsFS() (embed.FS, string) {
	if db.driver == DriverPostgres {
		return postgresMigrations, DriverPostgres
	}
	return sqliteMigrations, DriverSQLite
}

type migration struct {
	version int
	name    string
}

// parseMigrations extracts and sorts migrations from directory entries.
func parseMigrations(entries []fs.DirEntry) ([]migration, error) {
	migrations := make([]migration, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		match := migrationFileRE.FindStringSubmatch(e.Name())
		if match == nil {
			continue
		}
		version, err := strconv.Atoi(match[1])
		if err != nil {
			return nil, fmt.Errorf("storage: invalid migration version in %q", e.Name())
		}
		migrations = append(migrations, migration{version: version, name: e.Name()})
	}
	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	return migrations, nil
}

// ensureMigrationsTable creates the migration bookkeeping table if absent.
func (db *DB) ensureMigrationsTable(ctx context.Context) error {
	stmt := `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`
	if db.driver == DriverPostgres {
		stmt = `CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`
	}
	_, err := db.ExecContext(ctx, stmt)
	return err
}

// appliedVersions returns the set of migration versions already applied.
func (db *DB) appliedVersions(ctx context.Context) (map[int]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("storage: query applied migrations: %w", err)
	}
	defer rows.Close()
	applied := make(map[int]bool)
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("storage: scan migration version: %w", err)
		}
		applied[version] = true
	}
	return applied, rows.Err()
}

// applyMigration runs a single migration and records its version inside one
// transaction, so a failed migration never leaves a partial state behind.
func (db *DB) applyMigration(ctx context.Context, version int, sql string) error {
	tx, err := db.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	statements := splitStatements(sql)
	for _, stmt := range statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("execute statement: %w", err)
		}
	}

	if db.driver == DriverPostgres {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version) VALUES ($1)`, version)
	} else {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			version, time.Now().UTC().Format(time.RFC3339Nano))
	}
	if err != nil {
		return fmt.Errorf("record migration version: %w", err)
	}
	return tx.Commit()
}

// splitStatements splits a migration script into individual statements on
// semicolons, ignoring empty statements.
func splitStatements(script string) []string {
	var statements []string
	for _, raw := range strings.Split(script, ";") {
		stmt := strings.TrimSpace(stripSQLComments(raw))
		if stmt != "" {
			statements = append(statements, stmt)
		}
	}
	return statements
}

// stripSQLComments removes `--` line comments from a SQL fragment.
func stripSQLComments(fragment string) string {
	var out strings.Builder
	for _, line := range strings.Split(fragment, "\n") {
		if idx := strings.Index(line, "--"); idx >= 0 {
			line = line[:idx]
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}
