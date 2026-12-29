package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// grantRole assigns a seeded role to a user via direct SQL, bypassing the
// admin API (which is what these tests exercise).
func grantRole(t *testing.T, rig *testRig, userID string, roleCode string) int64 {
	t.Helper()
	var roleID int64
	if err := rig.db.QueryRow(`SELECT id FROM roles WHERE code = ?`, roleCode).Scan(&roleID); err != nil {
		t.Fatalf("query role %q: %v", roleCode, err)
	}
	if _, err := rig.db.Exec(`INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, '2026-01-01T00:00:00.000Z')`,
		userID, roleID); err != nil {
		t.Fatalf("grant role %q: %v", roleCode, err)
	}
	return roleID
}

// adminRig logs in the first account and grants it the ADMIN role.
func adminRig(t *testing.T) (*testRig, []*http.Cookie, string) {
	t.Helper()
	rig := newTestRig(t)
	cookies, csrf := loggedIn(t, rig)
	grantRole(t, rig, onlyUserID(t, rig), auth.RoleAdminCode)
	return rig, cookies, csrf
}

func TestAdminEndpointsRequireAuthentication(t *testing.T) {
	rig := newTestRig(t)

	for _, path := range []string{
		"/api/v1/admin/permissions",
		"/api/v1/admin/roles",
		"/api/v1/admin/users",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		rig.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without auth = %d, want %d", path, rec.Code, http.StatusUnauthorized)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("GET %s Content-Type = %q, want problem+json", path, ct)
		}
	}
}

func TestAdminEndpointsForbidUsersWithoutPermission(t *testing.T) {
	rig := newTestRig(t)
	cookies, _ := loggedIn(t, rig) // no roles at all

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/roles", nil)
	req.Header.Set("Accept", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want problem+json", ct)
	}
}

func TestAdminMutationsRequireCSRF(t *testing.T) {
	rig, cookies, _ := adminRig(t)

	// POST /api/v1/admin/roles without any CSRF material.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/roles",
		strings.NewReader(`{"code":"X_ROLE","name":"X"}`))
	req.Header.Set("Content-Type", "application/json")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("POST roles without CSRF = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestAdminRoleListing(t *testing.T) {
	rig, cookies, _ := adminRig(t)

	// Permission catalog.
	var perms struct {
		Items []struct {
			Code        string `json:"code"`
			Description string `json:"description"`
		} `json:"items"`
	}
	rec := doJSON(t, rig, http.MethodGet, "/api/v1/admin/permissions", cookies, "", nil, &perms)
	if rec.Code != http.StatusOK {
		t.Fatalf("permissions status = %d, want %d", rec.Code, http.StatusOK)
	}
	if len(perms.Items) != 12 {
		t.Errorf("permissions = %d, want 12", len(perms.Items))
	}

	// Role listing with permissions and user counts.
	var roles struct {
		Items []struct {
			ID          int64    `json:"id"`
			Code        string   `json:"code"`
			IsSystem    bool     `json:"is_system"`
			Permissions []string `json:"permissions"`
			UserCount   int      `json:"user_count"`
		} `json:"items"`
	}
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/roles", cookies, "", nil, &roles)
	if rec.Code != http.StatusOK {
		t.Fatalf("roles status = %d, want %d", rec.Code, http.StatusOK)
	}
	if len(roles.Items) != 3 {
		t.Fatalf("roles = %d, want 3", len(roles.Items))
	}
	// ADMIN is first (highest priority) and the logged-in admin holds it.
	if roles.Items[0].Code != auth.RoleAdminCode {
		t.Errorf("first role = %q, want ADMIN", roles.Items[0].Code)
	}
	if roles.Items[0].UserCount != 1 {
		t.Errorf("ADMIN user_count = %d, want 1", roles.Items[0].UserCount)
	}
	if !roles.Items[0].IsSystem {
		t.Errorf("ADMIN is not marked as a system role")
	}

	// Single role detail.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/roles/1", cookies, "", nil, &roles)
	if rec.Code != http.StatusOK {
		t.Fatalf("role detail status = %d, want %d", rec.Code, http.StatusOK)
	}
	// Unknown role.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/roles/9999", cookies, "", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown role = %d, want %d", rec.Code, http.StatusNotFound)
	}
	// Malformed ID.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/roles/abc", cookies, "", nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed role ID = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestAdminRoleCreateValidation(t *testing.T) {
	rig, cookies, csrf := adminRig(t)

	tests := []struct {
		name    string
		payload map[string]any
		status  int
	}{
		{"valid lowercase code normalized", map[string]any{
			"code": "test_role", "name": "Test Role", "permissions": []string{"ROLE_VIEW"},
		}, http.StatusCreated},
		{"duplicate code", map[string]any{
			"code": "ADMIN", "name": "Dup",
		}, http.StatusConflict},
		{"unknown permission", map[string]any{
			"code": "BAD_PERM", "name": "Bad", "permissions": []string{"NOPE"},
		}, http.StatusBadRequest},
		{"invalid code", map[string]any{
			"code": "1nvalid-code", "name": "Bad",
		}, http.StatusBadRequest},
		{"empty name", map[string]any{
			"code": "NO_NAME", "name": "  ",
		}, http.StatusBadRequest},
		{"unknown field", map[string]any{
			"code": "EVIL", "name": "Evil", "is_system": true,
		}, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doJSON(t, rig, http.MethodPost, "/api/v1/admin/roles", cookies, csrf, tt.payload, nil)
			if rec.Code != tt.status {
				t.Errorf("status = %d, want %d (body: %s)", rec.Code, tt.status, rec.Body.String())
			}
		})
	}
	// Only the valid role was created.
	var count int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM roles`).Scan(&count); err != nil {
		t.Fatalf("count roles: %v", err)
	}
	if count != 4 {
		t.Errorf("roles = %d, want 4 (3 seeded + 1 created)", count)
	}
}

func TestAdminRoleUpdateAndDelete(t *testing.T) {
	rig, cookies, csrf := adminRig(t)

	// Create a custom role.
	var created struct {
		ID int64 `json:"id"`
	}
	rec := doJSON(t, rig, http.MethodPost, "/api/v1/admin/roles", cookies, csrf,
		map[string]any{"code": "CUSTOM", "name": "Custom", "permissions": []string{"ROLE_VIEW"}}, &created)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, want %d", rec.Code, http.StatusCreated)
	}

	// Update replaces the permission set.
	rec = doJSON(t, rig, http.MethodPatch, "/api/v1/admin/roles/"+itoa64(created.ID), cookies, csrf,
		map[string]any{"name": "Custom v2", "description": "Updated", "priority": 3,
			"permissions": []string{"ROLE_VIEW", "USER_VIEW"}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("update status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	var perms int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM role_permissions WHERE role_id = ?`, created.ID).Scan(&perms); err != nil {
		t.Fatalf("count role permissions: %v", err)
	}
	if perms != 2 {
		t.Errorf("role permissions = %d, want 2 after update", perms)
	}

	// The ADMIN role is strictly immutable: renaming, permission changes,
	// and deletion are all rejected with a clear 403 problem.
	var adminID int64
	if err := rig.db.QueryRow(`SELECT id FROM roles WHERE code = 'ADMIN'`).Scan(&adminID); err != nil {
		t.Fatalf("query admin role: %v", err)
	}
	for name, test := range map[string]struct {
		method  string
		payload map[string]any
	}{
		"rename": {http.MethodPatch, map[string]any{
			"name": "Renamed Administrator", "description": "changed", "priority": 1,
			"permissions": []string{"ROLE_VIEW"},
		}},
		"strip permissions": {http.MethodPatch, map[string]any{
			"name": "Administrator", "permissions": []string{"ROLE_VIEW"},
		}},
		"delete": {http.MethodDelete, nil},
	} {
		t.Run("ADMIN "+name, func(t *testing.T) {
			path := "/api/v1/admin/roles/" + itoa64(adminID)
			var body any
			rec := doJSON(t, rig, test.method, path, cookies, csrf, test.payload, &body)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "immutable") {
				t.Errorf("rejection is not explicit about immutability: %s", rec.Body.String())
			}
		})
	}
	// The ADMIN role and all of its grants survived untouched.
	var adminName string
	if err := rig.db.QueryRow(`SELECT name FROM roles WHERE id = ?`, adminID).Scan(&adminName); err != nil {
		t.Fatalf("query admin name: %v", err)
	}
	if adminName != "Administrator" {
		t.Errorf("ADMIN name = %q, want the immutable seeded name", adminName)
	}
	var adminPerms int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM role_permissions WHERE role_id = ?`, adminID).Scan(&adminPerms); err != nil {
		t.Fatalf("count admin permissions: %v", err)
	}
	if adminPerms != 12 {
		t.Errorf("ADMIN permissions = %d, want 12", adminPerms)
	}

	// Other system roles remain protected from deletion (409).
	var modRoleID int64
	if err := rig.db.QueryRow(`SELECT id FROM roles WHERE code = 'MODERATOR'`).Scan(&modRoleID); err != nil {
		t.Fatalf("query moderator role: %v", err)
	}
	rec = doJSON(t, rig, http.MethodDelete, "/api/v1/admin/roles/"+itoa64(modRoleID), cookies, csrf, nil, nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("delete system role = %d, want %d", rec.Code, http.StatusConflict)
	}

	// Assigned roles cannot be deleted.
	adminUserID := onlyUserID(t, rig)
	if _, err := rig.db.Exec(`INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, '2026-01-01T00:00:00.000Z')`, adminUserID, created.ID); err != nil {
		t.Fatalf("assign role: %v", err)
	}
	rec = doJSON(t, rig, http.MethodDelete, "/api/v1/admin/roles/"+itoa64(created.ID), cookies, csrf, nil, nil)
	if rec.Code != http.StatusConflict {
		t.Errorf("delete assigned role = %d, want %d", rec.Code, http.StatusConflict)
	}

	// Unassigned custom roles can be deleted.
	if _, err := rig.db.Exec(`DELETE FROM user_roles WHERE role_id = ?`, created.ID); err != nil {
		t.Fatalf("unassign role: %v", err)
	}
	rec = doJSON(t, rig, http.MethodDelete, "/api/v1/admin/roles/"+itoa64(created.ID), cookies, csrf, nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Errorf("delete unassigned role = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestAdminUserSearch(t *testing.T) {
	rig, cookies, _ := adminRig(t)

	// Additional users with searchable names.
	extraIDs := []string{
		"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
	}
	for i, name := range []string{"Grace Hopper", "alan turing"} {
		subject := "search-sub-" + itoa64(int64(i))
		if _, err := rig.db.Exec(`INSERT INTO users (id, display_name, avatar_config) VALUES (?, ?, '{}')`,
			extraIDs[i], name); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		if _, err := rig.db.Exec(`INSERT INTO user_identities (user_id, provider, provider_user_id, created_at) VALUES (?, 'google', ?, '2026-01-01T00:00:00.000Z')`,
			extraIDs[i], subject); err != nil {
			t.Fatalf("insert identity: %v", err)
		}
	}

	var result struct {
		Items []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
		} `json:"items"`
		Page  int `json:"page"`
		Size  int `json:"size"`
		Total int `json:"total"`
	}

	// Case-insensitive name search.
	rec := doJSON(t, rig, http.MethodGet, "/api/v1/admin/users?query=GRACE", cookies, "", nil, &result)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if result.Total != 1 || len(result.Items) != 1 || result.Items[0].DisplayName != "Grace Hopper" {
		t.Errorf("search GRACE = %+v, want Grace Hopper", result)
	}

	// Exact UUID match.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users?query="+extraIDs[0], cookies, "", nil, &result)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if result.Total != 1 || len(result.Items) != 1 || result.Items[0].ID != extraIDs[0] {
		t.Errorf("search ID %s = %+v, want exactly that user", extraIDs[0], result)
	}
	// Legacy numeric IDs no longer match.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users?query=10", cookies, "", nil, &result)
	if rec.Code != http.StatusOK || result.Total != 0 {
		t.Errorf("search numeric legacy ID = status %d total %d, want 200/0", rec.Code, result.Total)
	}

	// Pagination.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users?page=0&size=2", cookies, "", nil, &result)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if result.Total != 3 || len(result.Items) != 2 {
		t.Errorf("page 0 = %d items (total %d), want 2 of 3", len(result.Items), result.Total)
	}
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users?page=1&size=2", cookies, "", nil, &result)
	if rec.Code != http.StatusOK || len(result.Items) != 1 {
		t.Errorf("page 1 = %d items (status %d), want 1", len(result.Items), rec.Code)
	}

	// Invalid pagination.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users?page=-1", cookies, "", nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("negative page = %d, want %d", rec.Code, http.StatusBadRequest)
	}

	// User detail: profile + roles + effective permissions.
	var detail struct {
		ID          string   `json:"id"`
		DisplayName string   `json:"display_name"`
		Roles       []any    `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	grantRole(t, rig, extraIDs[0], "MODERATOR")
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users/"+extraIDs[0], cookies, "", nil, &detail)
	if rec.Code != http.StatusOK {
		t.Fatalf("user detail status = %d, want %d", rec.Code, http.StatusOK)
	}
	if detail.DisplayName != "Grace Hopper" || len(detail.Roles) != 1 {
		t.Errorf("user detail = %+v", detail)
	}
	if len(detail.Permissions) != 3 { // MODERATOR: COMMENT_DELETE_ANY, USER_VIEW, USER_SEARCH
		t.Errorf("MODERATOR permissions = %v, want 3 codes", detail.Permissions)
	}

	// Unknown user.
	rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users/11111111-1111-4111-8111-111111111111", cookies, "", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown user = %d, want %d", rec.Code, http.StatusNotFound)
	}
	// Malformed user ID (legacy numeric included).
	for _, bad := range []string{"1", "9999", "not-a-uuid", "11111111-1111-4111-8111-11111111111A"} {
		rec = doJSON(t, rig, http.MethodGet, "/api/v1/admin/users/"+bad, cookies, "", nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("malformed user ID %q = %d, want %d", bad, rec.Code, http.StatusBadRequest)
		}
	}
}

func TestAdminRoleAssignmentAndImmediateRevocation(t *testing.T) {
	rig := newTestRig(t)

	// The first logged-in user becomes the admin.
	adminCookies, adminCSRF := loggedIn(t, rig)
	adminUserID := onlyUserID(t, rig)
	grantRole(t, rig, adminUserID, auth.RoleAdminCode)

	// Register a second account through the provider flow.
	rig.google.setSubject("second-sub")
	secondRec := performGoogleLogin(t, rig, "/")
	secondCookies := sessionCookies(t, secondRec)
	var second struct {
		ID string `json:"id"`
	}
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	for _, cookie := range secondCookies {
		meReq.AddCookie(cookie)
	}
	meRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(meRec, meReq)
	if err := json.Unmarshal(meRec.Body.Bytes(), &second); err != nil {
		t.Fatalf("decode second /me: %v", err)
	}
	if !domain.IsValidUserID(second.ID) || second.ID == adminUserID {
		t.Fatalf("second user ID = %q, want a distinct UUIDv4 account", second.ID)
	}

	// The admin assigns MODERATOR to the second account via the API.
	var modID int64
	if err := rig.db.QueryRow(`SELECT id FROM roles WHERE code = 'MODERATOR'`).Scan(&modID); err != nil {
		t.Fatalf("query moderator role: %v", err)
	}
	rec := doJSON(t, rig, http.MethodPut, "/api/v1/admin/users/"+second.ID+"/roles", adminCookies, adminCSRF,
		map[string]any{"role_ids": []int64{modID}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("assign roles status = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}

	// The second account can now search (MODERATOR holds USER_SEARCH).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users?query=ada", nil)
	req.Header.Set("Accept", "application/json")
	for _, cookie := range secondCookies {
		req.AddCookie(cookie)
	}
	searchRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(searchRec, req)
	if searchRec.Code != http.StatusOK {
		t.Fatalf("moderator search = %d, want %d", searchRec.Code, http.StatusOK)
	}

	// But not role management.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/admin/roles", nil)
	req.Header.Set("Accept", "application/json")
	for _, cookie := range secondCookies {
		req.AddCookie(cookie)
	}
	rolesRec := httptest.NewRecorder()
	rig.handler.ServeHTTP(rolesRec, req)
	if rolesRec.Code != http.StatusForbidden {
		t.Errorf("moderator role listing = %d, want %d", rolesRec.Code, http.StatusForbidden)
	}

	// Revoking the role takes effect on the very next request.
	rec = doJSON(t, rig, http.MethodPut, "/api/v1/admin/users/"+second.ID+"/roles", adminCookies, adminCSRF,
		map[string]any{"role_ids": []int64{}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke roles status = %d, want %d", rec.Code, http.StatusOK)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/admin/users?query=ada", nil)
	req.Header.Set("Accept", "application/json")
	for _, cookie := range secondCookies {
		req.AddCookie(cookie)
	}
	searchRec = httptest.NewRecorder()
	rig.handler.ServeHTTP(searchRec, req)
	if searchRec.Code != http.StatusForbidden {
		t.Errorf("revoked moderator search = %d, want %d (immediate revocation)", searchRec.Code, http.StatusForbidden)
	}
}

func TestAdminLastAdminProtection(t *testing.T) {
	rig, cookies, csrf := adminRig(t)

	// The logged-in user is the only ADMIN: demoting self must fail.
	adminUserID := onlyUserID(t, rig)
	var userRoleID int64
	if err := rig.db.QueryRow(`SELECT id FROM roles WHERE code = 'USER'`).Scan(&userRoleID); err != nil {
		t.Fatalf("query user role: %v", err)
	}
	rec := doJSON(t, rig, http.MethodPut, "/api/v1/admin/users/"+adminUserID+"/roles", cookies, csrf,
		map[string]any{"role_ids": []int64{userRoleID}}, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("last-admin demotion = %d, want %d (body: %s)", rec.Code, http.StatusConflict, rec.Body.String())
	}
	// The ADMIN assignment survived.
	var adminCount int
	if err := rig.db.QueryRow(`SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.code = 'ADMIN'`).Scan(&adminCount); err != nil {
		t.Fatalf("count admins: %v", err)
	}
	if adminCount != 1 {
		t.Errorf("admins = %d, want 1 (demotion must be rejected)", adminCount)
	}

	// Assigning an additional admin makes the first demotion possible.
	var adminID int64
	if err := rig.db.QueryRow(`SELECT id FROM roles WHERE code = 'ADMIN'`).Scan(&adminID); err != nil {
		t.Fatalf("query admin role: %v", err)
	}
	secondAdminID := domain.NewUserID()
	if _, err := rig.db.Exec(`INSERT INTO users (id, display_name, avatar_config) VALUES (?, 'Second Admin', '{}')`, secondAdminID); err != nil {
		t.Fatalf("insert second user: %v", err)
	}
	if _, err := rig.db.Exec(`INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, '2026-01-01T00:00:00.000Z')`, secondAdminID, adminID); err != nil {
		t.Fatalf("grant second admin: %v", err)
	}
	rec = doJSON(t, rig, http.MethodPut, "/api/v1/admin/users/"+adminUserID+"/roles", cookies, csrf,
		map[string]any{"role_ids": []int64{userRoleID}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("demotion with another admin = %d, want %d (body: %s)", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestMeIncludesRBAC(t *testing.T) {
	rig, cookies, _ := adminRig(t)

	var body struct {
		Roles []struct {
			Code string `json:"code"`
			Name string `json:"name"`
		} `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	rec := doJSON(t, rig, http.MethodGet, "/api/v1/auth/me", cookies, "", nil, &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	// The account holds the default USER role (assigned at registration)
	// plus the granted ADMIN role.
	codes := make([]string, 0, len(body.Roles))
	for _, role := range body.Roles {
		codes = append(codes, role.Code)
	}
	if !containsString(codes, "USER") || !containsString(codes, auth.RoleAdminCode) {
		t.Errorf("roles = %v, want USER and ADMIN", codes)
	}
	if len(body.Permissions) != 12 {
		t.Errorf("ADMIN permissions = %d, want 12", len(body.Permissions))
	}
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// itoa64 formats an int64 for URL construction in tests.
func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}
