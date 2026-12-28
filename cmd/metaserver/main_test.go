package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/avatar"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
	"github.com/herrcht/herrcht-metaserver/internal/storage"
)

func openAdminTestDB(t *testing.T) (*storage.DB, *storage.AccountRepository, *storage.RBACRepository) {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("storage.Open() returned error: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, storage.NewAccountRepository(db), storage.NewRBACRepository(db)
}

func createCLITestUser(t *testing.T, accounts *storage.AccountRepository, subject string) int64 {
	t.Helper()
	cfg, err := avatar.MarshalJSONString(avatar.Default())
	if err != nil {
		t.Fatalf("marshal default avatar: %v", err)
	}
	user, _, err := accounts.CreateUserWithIdentity(context.Background(), domain.ProviderGoogle, subject, "CLI User", cfg)
	if err != nil {
		t.Fatalf("create test user: %v", err)
	}
	return user.ID
}

func roleCodes(t *testing.T, rbac *storage.RBACRepository, userID int64) map[string]bool {
	t.Helper()
	assignments, err := rbac.ListUserRoles(context.Background(), userID)
	if err != nil {
		t.Fatalf("ListUserRoles() returned error: %v", err)
	}
	codes := make(map[string]bool, len(assignments))
	for _, assignment := range assignments {
		codes[assignment.RoleCode] = true
	}
	return codes
}

func TestParseAdminArgs(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    adminCommandOptions
		wantErr string
	}{
		{name: "promote numeric", args: []string{"42"}, want: adminCommandOptions{userID: 42}},
		{name: "revoke before id", args: []string{"--revoke", "7"}, want: adminCommandOptions{userID: 7, revoke: true}},
		{name: "revoke after id", args: []string{"7", "--revoke"}, want: adminCommandOptions{userID: 7, revoke: true}},
		{name: "missing id", args: nil, wantErr: "usage:"},
		{name: "negative id", args: []string{"-1"}, wantErr: "unknown flag"},
		{name: "zero id", args: []string{"0"}, wantErr: "positive integer"},
		{name: "non numeric", args: []string{"ada"}, wantErr: "positive integer"},
		{name: "extra id", args: []string{"1", "2"}, wantErr: "exactly one"},
		{name: "unknown flag", args: []string{"--force", "1"}, wantErr: "unknown flag"},
		{name: "help", args: []string{"--help"}, wantErr: "usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseAdminArgs(tt.args)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseAdminArgs(%v) error = %v, want containing %q", tt.args, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseAdminArgs(%v) returned error: %v", tt.args, err)
			}
			if got != tt.want {
				t.Errorf("parseAdminArgs(%v) = %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}
}

func TestApplyAdminRolePromotesAndRevokes(t *testing.T) {
	db, accounts, rbac := openAdminTestDB(t)
	userID := createCLITestUser(t, accounts, "cli-admin-sub")
	ctx := context.Background()

	if codes := roleCodes(t, rbac, userID); !codes[roleUserCode] || codes[auth.RoleAdminCode] {
		t.Fatalf("new account roles = %v, want USER only", codes)
	}

	var out bytes.Buffer
	if err := applyAdminRole(ctx, db, adminCommandOptions{userID: userID}, &out); err != nil {
		t.Fatalf("promote returned error: %v", err)
	}
	if !strings.Contains(out.String(), "promoted to ADMIN") {
		t.Errorf("promote output = %q, want a clear confirmation", out.String())
	}
	codes := roleCodes(t, rbac, userID)
	if !codes[roleUserCode] || !codes[auth.RoleAdminCode] {
		t.Errorf("promoted roles = %v, want USER and ADMIN", codes)
	}

	// Promotion is idempotent and reports that the role was already held.
	out.Reset()
	if err := applyAdminRole(ctx, db, adminCommandOptions{userID: userID}, &out); err != nil {
		t.Fatalf("second promote returned error: %v", err)
	}
	if !strings.Contains(out.String(), "already has the ADMIN role") {
		t.Errorf("idempotent promote output = %q", out.String())
	}

	out.Reset()
	if err := applyAdminRole(ctx, db, adminCommandOptions{userID: userID, revoke: true}, &out); err != nil {
		t.Fatalf("revoke returned error: %v", err)
	}
	if !strings.Contains(out.String(), "reverted to USER") {
		t.Errorf("revoke output = %q, want a clear confirmation", out.String())
	}
	codes = roleCodes(t, rbac, userID)
	if codes[auth.RoleAdminCode] || !codes[roleUserCode] {
		t.Errorf("revoked roles = %v, want USER only", codes)
	}

	// Revoking an account that is not an admin keeps USER and succeeds.
	out.Reset()
	if err := applyAdminRole(ctx, db, adminCommandOptions{userID: userID, revoke: true}, &out); err != nil {
		t.Fatalf("second revoke returned error: %v", err)
	}
	if !strings.Contains(out.String(), "did not have the ADMIN role") {
		t.Errorf("idempotent revoke output = %q", out.String())
	}
	if codes = roleCodes(t, rbac, userID); !codes[roleUserCode] || codes[auth.RoleAdminCode] {
		t.Errorf("roles after second revoke = %v, want USER only", codes)
	}
}

func TestApplyAdminRoleRejectsUnknownAccount(t *testing.T) {
	db, _, _ := openAdminTestDB(t)
	var out bytes.Buffer
	err := applyAdminRole(context.Background(), db, adminCommandOptions{userID: 9999}, &out)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("applyAdminRole(unknown) error = %v, want account not found", err)
	}
}

func TestRunAdminCLIUsesConfiguredDatabase(t *testing.T) {
	// End-to-end through config.Load + runAdminCLI against a real on-disk
	// SQLite database, mirroring how the operator invokes the command.
	dsn := filepath.Join(t.TempDir(), "metaserver.db")
	t.Setenv("DB_DRIVER", storage.DriverSQLite)
	t.Setenv("DB_DSN", dsn)
	t.Setenv("APP_ENV", "test")

	setupDB, err := storage.Open(context.Background(), storage.DriverSQLite, dsn)
	if err != nil {
		t.Fatalf("open setup DB: %v", err)
	}
	ctx := context.Background()
	accounts := storage.NewAccountRepository(setupDB)
	cfg, err := avatar.MarshalJSONString(avatar.Default())
	if err != nil {
		t.Fatalf("marshal default avatar: %v", err)
	}
	user, _, err := accounts.CreateUserWithIdentity(ctx, domain.ProviderGoogle, "run-cli-sub", "Ada", cfg)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := setupDB.Close(); err != nil {
		t.Fatalf("close setup DB: %v", err)
	}

	var out bytes.Buffer
	if err := runAdminCLI([]string{strings.TrimSpace("1")}, &out); err != nil {
		t.Fatalf("runAdminCLI(promote) returned error: %v", err)
	}
	if user.ID != 1 {
		t.Fatalf("test user ID = %d, want 1", user.ID)
	}
	if !strings.Contains(out.String(), "Account 1 promoted to ADMIN.") {
		t.Errorf("promote stdout = %q", out.String())
	}

	// Verify persistence with a fresh connection.
	verifyDB, err := storage.Open(ctx, storage.DriverSQLite, dsn)
	if err != nil {
		t.Fatalf("open verify DB: %v", err)
	}
	t.Cleanup(func() { _ = verifyDB.Close() })
	codes := roleCodes(t, storage.NewRBACRepository(verifyDB), user.ID)
	if !codes[auth.RoleAdminCode] {
		t.Errorf("roles after CLI promote = %v, want ADMIN", codes)
	}

	out.Reset()
	if err := runAdminCLI([]string{"--revoke", "1"}, &out); err != nil {
		t.Fatalf("runAdminCLI(revoke) returned error: %v", err)
	}
	if !strings.Contains(out.String(), "reverted to USER") {
		t.Errorf("revoke stdout = %q", out.String())
	}
	codes = roleCodes(t, storage.NewRBACRepository(verifyDB), user.ID)
	if codes[auth.RoleAdminCode] || !codes[roleUserCode] {
		t.Errorf("roles after CLI revoke = %v, want USER only", codes)
	}
}
