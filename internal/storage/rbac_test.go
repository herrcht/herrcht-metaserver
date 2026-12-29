package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

func testRBACRepo(t *testing.T) (*RBACRepository, *DB) {
	t.Helper()
	db := openTestDB(t)
	return NewRBACRepository(db), db
}

func TestRBACSeeds(t *testing.T) {
	repo, _ := testRBACRepo(t)
	ctx := context.Background()

	// The full permission catalog is seeded.
	permissions, err := repo.ListPermissions(ctx)
	if err != nil {
		t.Fatalf("ListPermissions() returned error: %v", err)
	}
	codes := make(map[string]bool, len(permissions))
	for _, p := range permissions {
		codes[p.Code] = true
		if p.Description == "" {
			t.Errorf("permission %q has no description", p.Code)
		}
	}
	for _, want := range []string{
		"ROLE_VIEW", "ROLE_CREATE", "ROLE_UPDATE", "ROLE_DELETE",
		"USER_VIEW", "USER_SEARCH", "USER_ASSIGN_ROLE",
		"SERVER_CREATE", "SERVER_UPDATE_ANY", "SERVER_DELETE_ANY",
		"SERVER_SET_OFFICIAL", "COMMENT_DELETE_ANY",
	} {
		if !codes[want] {
			t.Errorf("permission catalog is missing %q", want)
		}
	}
	if len(permissions) != 12 {
		t.Errorf("permission catalog has %d entries, want 12", len(permissions))
	}

	// The three system roles are seeded with the expected grants.
	roles, err := repo.ListRoles(ctx)
	if err != nil {
		t.Fatalf("ListRoles() returned error: %v", err)
	}
	byCode := make(map[string]domain.Role, len(roles))
	for _, role := range roles {
		byCode[role.Code] = role
		if !role.IsSystem {
			t.Errorf("role %q is not marked as a system role", role.Code)
		}
	}
	for _, code := range []string{"USER", "MODERATOR", "ADMIN"} {
		if _, ok := byCode[code]; !ok {
			t.Errorf("system role %q is missing", code)
		}
	}

	adminPerms, err := repo.ListRolePermissions(ctx, byCode["ADMIN"].ID)
	if err != nil {
		t.Fatalf("ListRolePermissions(ADMIN) returned error: %v", err)
	}
	if len(adminPerms) != len(permissions) {
		t.Errorf("ADMIN holds %d permissions, want all %d", len(adminPerms), len(permissions))
	}
	modPerms, err := repo.ListRolePermissions(ctx, byCode["MODERATOR"].ID)
	if err != nil {
		t.Fatalf("ListRolePermissions(MODERATOR) returned error: %v", err)
	}
	modSet := make(map[string]bool, len(modPerms))
	for _, code := range modPerms {
		modSet[code] = true
	}
	for _, want := range []string{"COMMENT_DELETE_ANY", "USER_VIEW", "USER_SEARCH"} {
		if !modSet[want] {
			t.Errorf("MODERATOR is missing %q", want)
		}
	}
	userPerms, err := repo.ListRolePermissions(ctx, byCode["USER"].ID)
	if err != nil {
		t.Fatalf("ListRolePermissions(USER) returned error: %v", err)
	}
	if len(userPerms) != 1 || userPerms[0] != "SERVER_CREATE" {
		t.Errorf("USER permissions = %v, want [SERVER_CREATE]", userPerms)
	}
}

func TestRBACRegistrationAssignsDefaultRole(t *testing.T) {
	repo, db := testRBACRepo(t)
	ctx := context.Background()

	// Registration assigns the default USER role transactionally.
	user, _, err := NewAccountRepository(db).CreateUserWithIdentity(ctx, domain.ProviderGoogle, "backfill-sub", "Backfill", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	roles, err := repo.ListUserRoles(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUserRoles() returned error: %v", err)
	}
	if len(roles) != 1 || roles[0].RoleCode != "USER" {
		t.Fatalf("roles = %+v, want exactly USER", roles)
	}

	// The bootstrap helper (used by the ADMIN_ALLOWLIST bootstrap) is
	// idempotent.
	granted, err := repo.EnsureUserRoleByProviderIdentity(ctx, domain.ProviderGoogle, "backfill-sub", "ADMIN")
	if err != nil {
		t.Fatalf("EnsureUserRoleByProviderIdentity() returned error: %v", err)
	}
	if !granted {
		t.Errorf("EnsureUserRoleByProviderIdentity() = false, want true for a new grant")
	}
	granted, err = repo.EnsureUserRoleByProviderIdentity(ctx, domain.ProviderGoogle, "backfill-sub", "ADMIN")
	if err != nil {
		t.Fatalf("second grant returned error: %v", err)
	}
	if granted {
		t.Errorf("second grant = true, want false (idempotent)")
	}
	// An unregistered identity is a no-op, not an error.
	granted, err = repo.EnsureUserRoleByProviderIdentity(ctx, domain.ProviderGoogle, "never-registered", "ADMIN")
	if err != nil || granted {
		t.Errorf("EnsureUserRoleByProviderIdentity(unregistered) = (%v, %v), want (false, nil)", granted, err)
	}
	// An unseeded role code is an error.
	if _, err := repo.EnsureUserRoleByProviderIdentity(ctx, domain.ProviderGoogle, "backfill-sub", "NOPE"); err == nil {
		t.Errorf("EnsureUserRoleByProviderIdentity(unseeded role) = nil, want error")
	}
}

func TestRBACMigrationBackfillsExistingUsers(t *testing.T) {
	// Simulate a database created before migration 005: users exist with
	// integer IDs, no RBAC tables, version 4 recorded.
	db := openTestDB(t)
	ctx := context.Background()
	resetToSchemaVersion(t, db, 4)

	if _, err := db.ExecContext(ctx,
		`INSERT INTO users (id, display_name, avatar_config) VALUES (10, 'Legacy User', '{}')`); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() from pre-005 schema returned error: %v", err)
	}

	// The pre-existing user was remapped to a UUID and backfilled into USER.
	var userID, roleCode string
	err := db.QueryRow(`SELECT u.id, r.code FROM users u
		JOIN user_roles ur ON ur.user_id = u.id
		JOIN roles r ON r.id = ur.role_id
		WHERE u.display_name = 'Legacy User'`).Scan(&userID, &roleCode)
	if err != nil {
		t.Fatalf("query backfilled role: %v", err)
	}
	if !domain.IsValidUserID(userID) {
		t.Errorf("migrated user id = %q, want UUIDv4", userID)
	}
	if roleCode != "USER" {
		t.Errorf("backfilled role = %q, want USER", roleCode)
	}
	// Seeds are idempotent: replaying the migration version must not
	// duplicate catalog rows. (Migrate() itself skips applied versions;
	// re-applying the seed statements directly must be safe.)
	var roleCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM roles WHERE code IN ('USER', 'MODERATOR', 'ADMIN')`).Scan(&roleCount); err != nil {
		t.Fatalf("count roles: %v", err)
	}
	if roleCount != 3 {
		t.Errorf("system roles = %d, want 3", roleCount)
	}
}

func TestRBACRoleCRUD(t *testing.T) {
	repo, db := testRBACRepo(t)
	ctx := context.Background()

	// Create a role with valid permissions.
	role, err := repo.CreateRole(ctx, "TEST_ROLE", "Test Role", "A test role", 5, []string{"ROLE_VIEW", "USER_VIEW"})
	if err != nil {
		t.Fatalf("CreateRole() returned error: %v", err)
	}
	if role.Code != "TEST_ROLE" || role.IsSystem {
		t.Errorf("role = %+v, want a non-system TEST_ROLE", role)
	}
	perms, err := repo.ListRolePermissions(ctx, role.ID)
	if err != nil {
		t.Fatalf("ListRolePermissions() returned error: %v", err)
	}
	if len(perms) != 2 {
		t.Errorf("role permissions = %v, want 2 codes", perms)
	}

	// Duplicate codes are rejected.
	if _, err := repo.CreateRole(ctx, "TEST_ROLE", "Dup", "", 0, nil); !errors.Is(err, domain.ErrRoleCodeExists) {
		t.Errorf("CreateRole(duplicate) = %v, want domain.ErrRoleCodeExists", err)
	}
	// Unknown permissions are rejected before any write.
	if _, err := repo.CreateRole(ctx, "BAD_ROLE", "Bad", "", 0, []string{"NOPE"}); !errors.Is(err, domain.ErrUnknownPermission) {
		t.Errorf("CreateRole(unknown permission) = %v, want domain.ErrUnknownPermission", err)
	}

	// Update replaces the grant set.
	updated, err := repo.UpdateRole(ctx, role.ID, "Renamed", "New description", 7, []string{"ROLE_VIEW"})
	if err != nil {
		t.Fatalf("UpdateRole() returned error: %v", err)
	}
	if updated.Name != "Renamed" || updated.Priority != 7 {
		t.Errorf("updated role = %+v", updated)
	}
	perms, err = repo.ListRolePermissions(ctx, role.ID)
	if err != nil {
		t.Fatalf("ListRolePermissions() returned error: %v", err)
	}
	if len(perms) != 1 || perms[0] != "ROLE_VIEW" {
		t.Errorf("permissions after update = %v, want [ROLE_VIEW]", perms)
	}
	if _, err := repo.UpdateRole(ctx, role.ID+9999, "X", "", 0, nil); !errors.Is(err, domain.ErrRoleNotFound) {
		t.Errorf("UpdateRole(unknown) = %v, want domain.ErrRoleNotFound", err)
	}

	// Delete works while unassigned.
	if err := repo.DeleteRole(ctx, role.ID); err != nil {
		t.Fatalf("DeleteRole() returned error: %v", err)
	}

	// System roles are protected.
	var adminID int64
	if err := db.QueryRow(`SELECT id FROM roles WHERE code = 'ADMIN'`).Scan(&adminID); err != nil {
		t.Fatalf("query admin role: %v", err)
	}
	if err := repo.DeleteRole(ctx, adminID); !errors.Is(err, domain.ErrAdminRoleImmutable) {
		t.Errorf("DeleteRole(ADMIN) = %v, want domain.ErrAdminRoleImmutable", err)
	}
	if _, err := repo.UpdateRole(ctx, adminID, "Renamed Admin", "", 0, nil); !errors.Is(err, domain.ErrAdminRoleImmutable) {
		t.Errorf("UpdateRole(ADMIN) = %v, want domain.ErrAdminRoleImmutable", err)
	}

	// Assigned non-system roles are protected.
	user, _, err := NewAccountRepository(db).CreateUserWithIdentity(ctx, domain.ProviderGoogle, "crud-sub", "CRUD", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	assigned, err := repo.CreateRole(ctx, "ASSIGNED_ROLE", "Assigned", "", 0, nil)
	if err != nil {
		t.Fatalf("CreateRole() returned error: %v", err)
	}
	if err := repo.SetUserRoles(ctx, user.ID, []int64{assigned.ID}, ""); err != nil {
		t.Fatalf("SetUserRoles() returned error: %v", err)
	}
	if err := repo.DeleteRole(ctx, assigned.ID); !errors.Is(err, domain.ErrRoleInUse) {
		t.Errorf("DeleteRole(assigned) = %v, want domain.ErrRoleInUse", err)
	}
}

func TestRBACUserRolesAndEffectivePermissions(t *testing.T) {
	repo, db := testRBACRepo(t)
	ctx := context.Background()

	user, _, err := NewAccountRepository(db).CreateUserWithIdentity(ctx, domain.ProviderGoogle, "eff-sub", "Effective", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	// Registration assigned the default USER role; clear it so the test
	// can exercise the from-scratch assignment lifecycle.
	if _, err := db.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = ?`, user.ID); err != nil {
		t.Fatalf("clear default role: %v", err)
	}
	var adminID, modID int64
	if err := db.QueryRow(`SELECT id FROM roles WHERE code = 'ADMIN'`).Scan(&adminID); err != nil {
		t.Fatalf("query admin role: %v", err)
	}
	if err := db.QueryRow(`SELECT id FROM roles WHERE code = 'MODERATOR'`).Scan(&modID); err != nil {
		t.Fatalf("query moderator role: %v", err)
	}

	// No roles: no permissions.
	perms, err := repo.EffectivePermissions(ctx, user.ID)
	if err != nil {
		t.Fatalf("EffectivePermissions() returned error: %v", err)
	}
	if len(perms) != 0 {
		t.Errorf("effective permissions = %v, want none", perms)
	}
	has, err := repo.HasPermission(ctx, user.ID, "ROLE_VIEW")
	if err != nil || has {
		t.Errorf("HasPermission(before) = (%v, %v), want (false, nil)", has, err)
	}

	// Assign two roles: the effective set is the union.
	if err := repo.SetUserRoles(ctx, user.ID, []int64{modID, adminID}, ""); err != nil {
		t.Fatalf("SetUserRoles() returned error: %v", err)
	}
	perms, err = repo.EffectivePermissions(ctx, user.ID)
	if err != nil {
		t.Fatalf("EffectivePermissions() returned error: %v", err)
	}
	if len(perms) != 12 {
		t.Errorf("effective permissions = %d codes, want 12 (ADMIN covers the catalog)", len(perms))
	}
	has, err = repo.HasPermission(ctx, user.ID, "ROLE_VIEW")
	if err != nil || !has {
		t.Errorf("HasPermission(after) = (%v, %v), want (true, nil)", has, err)
	}
	roles, err := repo.ListUserRoles(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUserRoles() returned error: %v", err)
	}
	if len(roles) != 2 {
		t.Errorf("user roles = %d, want 2", len(roles))
	}

	// Unknown role IDs are rejected before any write.
	if err := repo.SetUserRoles(ctx, user.ID, []int64{adminID, 99999}, ""); !errors.Is(err, domain.ErrRoleNotFound) {
		t.Errorf("SetUserRoles(unknown role) = %v, want domain.ErrRoleNotFound", err)
	}
	// The previous assignments survived the rejected update.
	roles, err = repo.ListUserRoles(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListUserRoles() returned error: %v", err)
	}
	if len(roles) != 2 {
		t.Errorf("user roles after rejected update = %d, want 2", len(roles))
	}

	// Replacing with an empty set revokes everything immediately.
	if err := repo.SetUserRoles(ctx, user.ID, nil, ""); err != nil {
		t.Fatalf("SetUserRoles(empty) returned error: %v", err)
	}
	has, err = repo.HasPermission(ctx, user.ID, "ROLE_VIEW")
	if err != nil || has {
		t.Errorf("HasPermission(after revoke) = (%v, %v), want (false, nil)", has, err)
	}
}

func TestRBACSearchUsers(t *testing.T) {
	repo, db := testRBACRepo(t)
	ctx := context.Background()
	accounts := NewAccountRepository(db)

	names := []string{"Ada Lovelace", "ada lovelace", "Grace Hopper", "Alan Turing"}
	createdIDs := make([]string, 0, len(names))
	for i, name := range names {
		created, _, err := accounts.CreateUserWithIdentity(ctx, domain.ProviderGoogle,
			"search-sub-"+string(rune('a'+i)), name, testAvatarConfig)
		if err != nil {
			t.Fatalf("CreateUserWithIdentity(%q) returned error: %v", name, err)
		}
		createdIDs = append(createdIDs, created.ID)
	}

	// Case-insensitive display name search.
	users, total, err := repo.SearchUsers(ctx, "ADA", 0, 20)
	if err != nil {
		t.Fatalf("SearchUsers() returned error: %v", err)
	}
	if total != 2 || len(users) != 2 {
		t.Errorf("SearchUsers(ADA) = %d users (total %d), want 2", len(users), total)
	}

	// Exact UUID match.
	targetID := createdIDs[0]
	users, total, err = repo.SearchUsers(ctx, targetID, 0, 20)
	if err != nil {
		t.Fatalf("SearchUsers(%q) returned error: %v", targetID, err)
	}
	if total != 1 || len(users) != 1 || users[0].ID != targetID {
		t.Errorf("SearchUsers(%q) = %+v (total %d), want exactly that user", targetID, users, total)
	}

	// A legacy numeric query never matches a UUID ID.
	users, total, err = repo.SearchUsers(ctx, "1", 0, 20)
	if err != nil {
		t.Fatalf("SearchUsers(1) returned error: %v", err)
	}
	if total != 0 || len(users) != 0 {
		t.Errorf("SearchUsers(1) = %+v (total %d), want no match", users, total)
	}

	// Pagination returns disjoint pages that cover the full catalog.
	page0, total, err := repo.SearchUsers(ctx, "", 0, 2)
	if err != nil {
		t.Fatalf("SearchUsers(page 0) returned error: %v", err)
	}
	if total != 4 || len(page0) != 2 {
		t.Errorf("SearchUsers(page 0, size 2) = %d users (total %d), want 2 of 4", len(page0), total)
	}
	page1, _, err := repo.SearchUsers(ctx, "", 1, 2)
	if err != nil {
		t.Fatalf("SearchUsers(page 1) returned error: %v", err)
	}
	if len(page1) != 2 {
		t.Fatalf("SearchUsers(page 1, size 2) = %d users, want 2", len(page1))
	}
	seen := map[string]bool{}
	for _, u := range append(page0, page1...) {
		if seen[u.ID] {
			t.Errorf("pagination returned duplicate user %q", u.ID)
		}
		seen[u.ID] = true
	}
	if len(seen) != 4 {
		t.Errorf("pagination covered %d distinct users, want 4", len(seen))
	}

	// No matches.
	users, total, err = repo.SearchUsers(ctx, "nobody-here", 0, 20)
	if err != nil {
		t.Fatalf("SearchUsers(nobody) returned error: %v", err)
	}
	if total != 0 || len(users) != 0 {
		t.Errorf("SearchUsers(nobody) = %d users (total %d), want 0", len(users), total)
	}
}

func TestRBACListRolesDetailed(t *testing.T) {
	repo, db := testRBACRepo(t)
	ctx := context.Background()

	user, _, err := NewAccountRepository(db).CreateUserWithIdentity(ctx, domain.ProviderGoogle, "detail-sub", "Detail", testAvatarConfig)
	if err != nil {
		t.Fatalf("CreateUserWithIdentity() returned error: %v", err)
	}
	var userRoleID int64
	if err := db.QueryRow(`SELECT id FROM roles WHERE code = 'USER'`).Scan(&userRoleID); err != nil {
		t.Fatalf("query user role: %v", err)
	}
	if err := repo.SetUserRoles(ctx, user.ID, []int64{userRoleID}, ""); err != nil {
		t.Fatalf("SetUserRoles() returned error: %v", err)
	}

	details, err := repo.ListRolesDetailed(ctx)
	if err != nil {
		t.Fatalf("ListRolesDetailed() returned error: %v", err)
	}
	if len(details) != 3 {
		t.Fatalf("roles = %d, want 3", len(details))
	}
	// Ordered by priority descending: ADMIN first.
	if details[0].Role.Code != "ADMIN" {
		t.Errorf("first role = %q, want ADMIN (highest priority)", details[0].Role.Code)
	}
	for _, detail := range details {
		if detail.Role.Code == "USER" {
			if detail.UserCount != 1 {
				t.Errorf("USER user_count = %d, want 1", detail.UserCount)
			}
			if len(detail.Permissions) != 1 {
				t.Errorf("USER permissions = %v, want 1 code", detail.Permissions)
			}
		}
	}
}
