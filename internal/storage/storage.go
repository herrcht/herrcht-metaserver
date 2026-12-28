// Package storage provides database access for the herrcht metaserver:
// connection management for SQLite and PostgreSQL, plus an embedded,
// idempotent SQL migration runner.
package storage

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	// PostgreSQL driver (database/sql interface).
	_ "github.com/jackc/pgx/v5/stdlib"
	// Pure-Go SQLite driver.
	_ "modernc.org/sqlite"
)

// Supported database drivers.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

// DB wraps a *sql.DB with metaserver-specific helpers.
type DB struct {
	*sql.DB
	driver string
}

// Driver reports the configured database driver ("sqlite" or "postgres").
func (db *DB) Driver() string { return db.driver }

// Open opens a database connection for the given driver and DSN, verifies
// connectivity, and applies all pending migrations.
func Open(ctx context.Context, driver, dsn string) (*DB, error) {
	d, err := openDB(driver, dsn)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := d.PingContext(pingCtx); err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("storage: ping %q database: %w", driver, err)
	}
	db := &DB{DB: d, driver: driver}
	if err := db.Migrate(ctx); err != nil {
		_ = d.Close()
		return nil, err
	}
	return db, nil
}

// openDB creates the underlying *sql.DB without pinging it.
func openDB(driver, dsn string) (*sql.DB, error) {
	switch driver {
	case DriverSQLite:
		sqliteDSN, err := sqliteDSN(dsn)
		if err != nil {
			return nil, err
		}
		db, err := sql.Open("sqlite", sqliteDSN)
		if err != nil {
			return nil, fmt.Errorf("storage: open sqlite: %w", err)
		}
		return db, nil
	case DriverPostgres:
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, fmt.Errorf("storage: open postgres: %w", err)
		}
		return db, nil
	default:
		return nil, fmt.Errorf("storage: unsupported database driver %q", driver)
	}
}

// sqliteDSN prepares a SQLite DSN: ensures the parent directory of file
// paths exists and enables foreign keys and a busy timeout. In-memory
// databases receive the same pragmas so tests exercise the same cascade
// behavior as production (note that each pooled ":memory:" connection
// owns a private database, so in-memory usage must stay sequential).
func sqliteDSN(dsn string) (string, error) {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	if dsn != ":memory:" {
		if dir := filepath.Dir(dsn); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return "", fmt.Errorf("storage: create database directory %q: %w", dir, err)
			}
		}
	}
	return dsn + sep + "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", nil
}

// Ping verifies database connectivity with a short timeout. It is used by
// the /readyz probe.
func (db *DB) Ping(ctx context.Context) error {
	pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return db.PingContext(pingCtx)
}
