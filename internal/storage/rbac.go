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

// adminRoleCode is the built-in administrator role. It is strictly
// immutable at the storage layer as well as in the auth service.
const adminRoleCode = "ADMIN"

// RBACRepository persists the global RBAC graph: the permission catalog,
// roles, role-permission grants, and global user-role assignments.
type RBACRepository struct {
	db *DB
}

// NewRBACRepository builds an RBAC repository on top of an open database.
func NewRBACRepository(db *DB) *RBACRepository {
	return &RBACRepository{db: db}
}

// ListPermissions returns the full permission catalog ordered by code.
func (r *RBACRepository) ListPermissions(ctx context.Context) ([]domain.Permission, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT code, description, created_at FROM permissions ORDER BY code`)
	if err != nil {
		return nil, fmt.Errorf("storage: list permissions: %w", err)
	}
	defer rows.Close()
	permissions := make([]domain.Permission, 0, 16)
	for rows.Next() {
		var (
			p       domain.Permission
			created any
		)
		if err := rows.Scan(&p.Code, &p.Description, &created); err != nil {
			return nil, fmt.Errorf("storage: scan permission: %w", err)
		}
		p.CreatedAt, err = toTime(created)
		if err != nil {
			return nil, fmt.Errorf("storage: scan permissions.created_at: %w", err)
		}
		permissions = append(permissions, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate permissions: %w", err)
	}
	return permissions, nil
}

// ListRoles returns every role ordered by priority (descending) then code.
func (r *RBACRepository) ListRoles(ctx context.Context) ([]domain.Role, error) {
	rows, err := r.db.QueryContext(ctx, roleSelectSQL+` ORDER BY priority DESC, code`)
	if err != nil {
		return nil, fmt.Errorf("storage: list roles: %w", err)
	}
	defer rows.Close()
	roles := make([]domain.Role, 0, 8)
	for rows.Next() {
		role, err := scanRole(rows)
		if err != nil {
			return nil, err
		}
		roles = append(roles, *role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate roles: %w", err)
	}
	return roles, nil
}

// ListRolesDetailed returns every role enriched with its permission codes
// and assigned user count (admin role listing).
func (r *RBACRepository) ListRolesDetailed(ctx context.Context) ([]domain.RoleDetail, error) {
	roles, err := r.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	permissionRows, err := r.db.QueryContext(ctx,
		`SELECT role_id, permission_code FROM role_permissions ORDER BY permission_code`)
	if err != nil {
		return nil, fmt.Errorf("storage: list role permissions: %w", err)
	}
	defer permissionRows.Close()
	permissions := make(map[int64][]string)
	for permissionRows.Next() {
		var roleID int64
		var code string
		if err := permissionRows.Scan(&roleID, &code); err != nil {
			return nil, fmt.Errorf("storage: scan role permission: %w", err)
		}
		permissions[roleID] = append(permissions[roleID], code)
	}
	if err := permissionRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate role permissions: %w", err)
	}
	countRows, err := r.db.QueryContext(ctx,
		`SELECT role_id, COUNT(*) FROM user_roles GROUP BY role_id`)
	if err != nil {
		return nil, fmt.Errorf("storage: count role users: %w", err)
	}
	defer countRows.Close()
	counts := make(map[int64]int)
	for countRows.Next() {
		var roleID int64
		var count int
		if err := countRows.Scan(&roleID, &count); err != nil {
			return nil, fmt.Errorf("storage: scan role user count: %w", err)
		}
		counts[roleID] = count
	}
	if err := countRows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate role user counts: %w", err)
	}
	details := make([]domain.RoleDetail, 0, len(roles))
	for _, role := range roles {
		details = append(details, domain.RoleDetail{
			Role:        role,
			Permissions: permissions[role.ID],
			UserCount:   counts[role.ID],
		})
	}
	return details, nil
}

// GetRole loads a single role by ID.
func (r *RBACRepository) GetRole(ctx context.Context, id int64) (*domain.Role, error) {
	row := r.db.QueryRowContext(ctx, roleSelectSQL+` WHERE id = ?`, id)
	role, err := scanRole(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrRoleNotFound
		}
		return nil, err
	}
	return role, nil
}

// GetRoleByCode loads a single role by its immutable code.
func (r *RBACRepository) GetRoleByCode(ctx context.Context, code string) (*domain.Role, error) {
	row := r.db.QueryRowContext(ctx, roleSelectSQL+` WHERE code = ?`, code)
	role, err := scanRole(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrRoleNotFound
		}
		return nil, err
	}
	return role, nil
}

// ListRolePermissions returns the permission codes granted to a role.
func (r *RBACRepository) ListRolePermissions(ctx context.Context, roleID int64) ([]string, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT permission_code FROM role_permissions WHERE role_id = ? ORDER BY permission_code`, roleID)
	if err != nil {
		return nil, fmt.Errorf("storage: list role permissions: %w", err)
	}
	defer rows.Close()
	codes := make([]string, 0, 8)
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, fmt.Errorf("storage: scan role permission: %w", err)
		}
		codes = append(codes, code)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate role permissions: %w", err)
	}
	return codes, nil
}

// CreateRole inserts a new (non-system) role and its permission grants in
// one transaction. Unknown permission codes and duplicate role codes are
// rejected before any write.
func (r *RBACRepository) CreateRole(ctx context.Context, code, name, description string, priority int, permissionCodes []string) (*domain.Role, error) {
	if err := ensurePermissionsExist(ctx, r.db, permissionCodes); err != nil {
		return nil, err
	}
	var exists int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles WHERE code = ?`, code).Scan(&exists)
	if err != nil {
		return nil, fmt.Errorf("storage: check role code: %w", err)
	}
	if exists > 0 {
		return nil, domain.ErrRoleCodeExists
	}

	now := ts(time.Now().UTC())
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("storage: begin create role: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	var id int64
	err = tx.QueryRowContext(ctx,
		`INSERT INTO roles (code, name, description, priority, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?) RETURNING id`,
		code, name, nullableString(description), priority, now, now).Scan(&id)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, domain.ErrRoleCodeExists
		}
		return nil, fmt.Errorf("storage: insert role: %w", err)
	}
	if err := insertRolePermissions(ctx, tx, id, permissionCodes); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("storage: commit create role: %w", err)
	}
	return r.GetRole(ctx, id)
}

// UpdateRole replaces the mutable fields (name, description, priority) and
// the complete permission grant set of a role. The role code is immutable.
func (r *RBACRepository) UpdateRole(ctx context.Context, id int64, name, description string, priority int, permissionCodes []string) (*domain.Role, error) {
	existing, err := r.GetRole(ctx, id)
	if err != nil {
		return nil, err
	}
	if existing.Code == adminRoleCode {
		return nil, domain.ErrAdminRoleImmutable
	}
	if err := ensurePermissionsExist(ctx, r.db, permissionCodes); err != nil {
		return nil, err
	}
	now := ts(time.Now().UTC())
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("storage: begin update role: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	res, err := tx.ExecContext(ctx,
		`UPDATE roles SET name = ?, description = ?, priority = ?, updated_at = ? WHERE id = ?`,
		name, nullableString(description), priority, now, id)
	if err != nil {
		return nil, fmt.Errorf("storage: update role: %w", err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return nil, domain.ErrRoleNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = ?`, id); err != nil {
		return nil, fmt.Errorf("storage: clear role permissions: %w", err)
	}
	if err := insertRolePermissions(ctx, tx, id, permissionCodes); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("storage: commit update role: %w", err)
	}
	return r.GetRole(ctx, id)
}

// DeleteRole removes a role. System roles (ErrSystemRole) and roles still
// assigned to users (ErrRoleInUse) are protected.
func (r *RBACRepository) DeleteRole(ctx context.Context, id int64) error {
	role, err := r.GetRole(ctx, id)
	if err != nil {
		return err
	}
	if role.Code == adminRoleCode {
		return domain.ErrAdminRoleImmutable
	}
	if role.IsSystem {
		return domain.ErrSystemRole
	}
	count, err := r.CountRoleUsers(ctx, id)
	if err != nil {
		return err
	}
	if count > 0 {
		return domain.ErrRoleInUse
	}
	if _, err := r.db.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id); err != nil {
		return fmt.Errorf("storage: delete role: %w", err)
	}
	return nil
}

// CountRoleUsers returns the number of users assigned to a role.
func (r *RBACRepository) CountRoleUsers(ctx context.Context, roleID int64) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE role_id = ?`, roleID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("storage: count role users: %w", err)
	}
	return count, nil
}

// CountUsersWithRole returns the number of users holding a role by code.
func (r *RBACRepository) CountUsersWithRole(ctx context.Context, roleCode string) (int, error) {
	var count int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.code = ?`,
		roleCode).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("storage: count users with role: %w", err)
	}
	return count, nil
}

// ListUserRoles returns the global role assignments of a user.
func (r *RBACRepository) ListUserRoles(ctx context.Context, userID string) ([]domain.UserRole, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT ur.user_id, ur.role_id, r.code, r.name, ur.assigned_by, ur.assigned_at
		 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		 WHERE ur.user_id = ? ORDER BY r.code`, userID)
	if err != nil {
		return nil, fmt.Errorf("storage: list user roles: %w", err)
	}
	defer rows.Close()
	assignments := make([]domain.UserRole, 0, 4)
	for rows.Next() {
		var (
			ur       domain.UserRole
			assigned sql.NullString
			at       any
		)
		if err := rows.Scan(&ur.UserID, &ur.RoleID, &ur.RoleCode, &ur.RoleName, &assigned, &at); err != nil {
			return nil, fmt.Errorf("storage: scan user role: %w", err)
		}
		if assigned.Valid {
			v := assigned.String
			ur.AssignedBy = &v
		}
		ur.AssignedAt, err = toTime(at)
		if err != nil {
			return nil, fmt.Errorf("storage: scan user_roles.assigned_at: %w", err)
		}
		assignments = append(assignments, ur)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate user roles: %w", err)
	}
	return assignments, nil
}

// SetUserRoles replaces the global role assignments of a user. Unknown
// role IDs are rejected before any write.
func (r *RBACRepository) SetUserRoles(ctx context.Context, userID string, roleIDs []int64, assignedBy string) error {
	for _, roleID := range roleIDs {
		var exists int
		if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles WHERE id = ?`, roleID).Scan(&exists); err != nil {
			return fmt.Errorf("storage: check role: %w", err)
		}
		if exists == 0 {
			return domain.ErrRoleNotFound
		}
	}
	now := ts(time.Now().UTC())
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: begin set user roles: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("storage: clear user roles: %w", err)
	}
	for _, roleID := range roleIDs {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at) VALUES (?, ?, ?, ?)`,
			userID, roleID, nullableUserID(assignedBy), now)
		if err != nil {
			return fmt.Errorf("storage: assign role: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: commit set user roles: %w", err)
	}
	return nil
}

// EffectivePermissions returns the union of the permissions granted by
// every role assigned to the user. The result is always computed fresh
// from the database, so revocations take effect immediately.
func (r *RBACRepository) EffectivePermissions(ctx context.Context, userID string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT DISTINCT rp.permission_code
		 FROM role_permissions rp
		 JOIN user_roles ur ON ur.role_id = rp.role_id
		 WHERE ur.user_id = ?
		 ORDER BY rp.permission_code`, userID)
	if err != nil {
		return nil, fmt.Errorf("storage: effective permissions: %w", err)
	}
	defer rows.Close()
	codes := make([]string, 0, 8)
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, fmt.Errorf("storage: scan permission: %w", err)
		}
		codes = append(codes, code)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: iterate permissions: %w", err)
	}
	return codes, nil
}

// HasPermission reports whether the user's effective permissions include
// the given code.
func (r *RBACRepository) HasPermission(ctx context.Context, userID string, code string) (bool, error) {
	var one int
	err := r.db.QueryRowContext(ctx,
		`SELECT 1
		 FROM role_permissions rp
		 JOIN user_roles ur ON ur.role_id = rp.role_id
		 WHERE ur.user_id = ? AND rp.permission_code = ?
		 LIMIT 1`, userID, code).Scan(&one)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("storage: has permission: %w", err)
	}
	return true, nil
}

// SearchUsers performs a case-insensitive paginated search by display
// name, plus an exact ID match when the query is a canonical UUIDv4. It
// returns the page of users and the total number of matches. The users
// table carries no PII (no emails, tokens, or provider columns).
func (r *RBACRepository) SearchUsers(ctx context.Context, query string, page, size int) ([]domain.User, int, error) {
	query = strings.TrimSpace(query)
	where := ""
	var args []any
	if query != "" {
		where = ` WHERE LOWER(display_name) LIKE ?`
		args = append(args, "%"+strings.ToLower(query)+"%")
		// Canonical UUID queries also match the exact internal ID. The
		// UUID check also keeps PostgreSQL from rejecting non-UUID text
		// compared against its UUID column.
		if domain.IsValidUserID(query) {
			where += ` OR id = ?`
			args = append(args, query)
		}
	}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("storage: count users: %w", err)
	}
	listSQL := `SELECT id, display_name, avatar_config, theme_preference, preferred_language, created_at, updated_at
	 FROM users` + where + ` ORDER BY id LIMIT ? OFFSET ?`
	listArgs := append(append([]any{}, args...), size, page*size)
	rows, err := r.db.QueryContext(ctx, listSQL, listArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("storage: search users: %w", err)
	}
	defer rows.Close()
	users := make([]domain.User, 0, size)
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		users = append(users, *user)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("storage: iterate users: %w", err)
	}
	return users, total, nil
}

// EnsureUserRoleByCode grants a role to an account by role code. It returns
// true when a new assignment row was created and false when the account
// already held the role (idempotent).
func (r *RBACRepository) EnsureUserRoleByCode(ctx context.Context, userID string, roleCode string, assignedBy string) (bool, error) {
	role, err := r.GetRoleByCode(ctx, roleCode)
	if err != nil {
		return false, err
	}
	_, err = r.db.ExecContext(ctx,
		`INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at) VALUES (?, ?, ?, ?)`,
		userID, role.ID, nullableUserID(assignedBy), ts(time.Now().UTC()))
	if err != nil {
		if isUniqueViolation(err) {
			return false, nil
		}
		return false, fmt.Errorf("storage: grant role %q: %w", roleCode, err)
	}
	return true, nil
}

// RemoveUserRoleByCode removes one global role assignment from an account
// by role code. It returns true when an assignment row was removed.
func (r *RBACRepository) RemoveUserRoleByCode(ctx context.Context, userID string, roleCode string) (bool, error) {
	role, err := r.GetRoleByCode(ctx, roleCode)
	if err != nil {
		return false, err
	}
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM user_roles WHERE user_id = ? AND role_id = ?`, userID, role.ID)
	if err != nil {
		return false, fmt.Errorf("storage: revoke role %q: %w", roleCode, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("storage: revoke role rows affected: %w", err)
	}
	return affected > 0, nil
}

// EnsureUserRoleByProviderIdentity grants a role to the account linked to
// a provider identity (ADMIN_ALLOWLIST bootstrap). It returns true when
// the assignment was created. Identities that are not registered yet are
// reported with false and no error — the grant can be applied later.
func (r *RBACRepository) EnsureUserRoleByProviderIdentity(ctx context.Context, provider, providerUserID, roleCode string) (bool, error) {
	if err := domain.ValidateProvider(provider); err != nil {
		return false, err
	}
	var userID string
	err := r.db.QueryRowContext(ctx,
		`SELECT user_id FROM user_identities WHERE provider = ? AND provider_user_id = ?`,
		provider, providerUserID).Scan(&userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil // not registered yet
		}
		return false, fmt.Errorf("storage: look up identity: %w", err)
	}
	var roleID int64
	err = r.db.QueryRowContext(ctx, `SELECT id FROM roles WHERE code = ?`, roleCode).Scan(&roleID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("storage: role %q is not seeded", roleCode)
		}
		return false, fmt.Errorf("storage: look up role: %w", err)
	}
	var exists int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = ?`, userID, roleID).Scan(&exists); err != nil {
		return false, fmt.Errorf("storage: check assignment: %w", err)
	}
	if exists > 0 {
		return false, nil
	}
	_, err = r.db.ExecContext(ctx,
		`INSERT INTO user_roles (user_id, role_id, assigned_at) VALUES (?, ?, ?)`,
		userID, roleID, ts(time.Now().UTC()))
	if err != nil {
		if isUniqueViolation(err) {
			return false, nil // concurrent grant: already done
		}
		return false, fmt.Errorf("storage: grant role: %w", err)
	}
	return true, nil
}

// roleSelectSQL is the shared projection for role rows.
const roleSelectSQL = `SELECT id, code, name, description, is_system, priority, created_at, updated_at FROM roles`

// scanRole reads a single roles row.
func scanRole(row scanner) (*domain.Role, error) {
	var (
		role        domain.Role
		description sql.NullString
		created     any
		updated     any
	)
	err := row.Scan(&role.ID, &role.Code, &role.Name, &description, &role.IsSystem,
		&role.Priority, &created, &updated)
	if err != nil {
		return nil, err
	}
	role.Description = description.String
	role.CreatedAt, err = toTime(created)
	if err != nil {
		return nil, fmt.Errorf("storage: scan roles.created_at: %w", err)
	}
	role.UpdatedAt, err = toTime(updated)
	if err != nil {
		return nil, fmt.Errorf("storage: scan roles.updated_at: %w", err)
	}
	return &role, nil
}

// ensurePermissionsExist rejects unknown permission codes before any write
// (the foreign key would catch them too, but with an opaque error).
func ensurePermissionsExist(ctx context.Context, db *DB, codes []string) error {
	if len(codes) == 0 {
		return nil
	}
	placeholders := make([]string, len(codes))
	args := make([]any, len(codes))
	for i, code := range codes {
		placeholders[i] = "?"
		args[i] = code
	}
	query := `SELECT COUNT(*) FROM permissions WHERE code IN (` + strings.Join(placeholders, ",") + `)`
	var count int
	if err := db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return fmt.Errorf("storage: verify permissions: %w", err)
	}
	if count != len(codes) {
		return domain.ErrUnknownPermission
	}
	return nil
}

// insertRolePermissions inserts the grant rows for a role inside an open
// transaction.
func insertRolePermissions(ctx context.Context, tx *sql.Tx, roleID int64, codes []string) error {
	for _, code := range codes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO role_permissions (role_id, permission_code) VALUES (?, ?)`,
			roleID, code); err != nil {
			return fmt.Errorf("storage: insert role permission: %w", err)
		}
	}
	return nil
}

// nullableString maps an empty string onto SQL NULL.
func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// nullableUserID maps an empty ID onto SQL NULL (no assigner).
func nullableUserID(v string) any {
	if v == "" {
		return nil
	}
	return v
}
