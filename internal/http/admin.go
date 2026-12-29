package http

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/herrcht/herrcht-metaserver/internal/auth"
	"github.com/herrcht/herrcht-metaserver/internal/domain"
)

// maxAdminBodyBytes bounds the JSON body of admin mutations.
const maxAdminBodyBytes = 16384

// adminPermissionsHandler lists the full permission catalog. Protected by
// ROLE_VIEW in the router.
func adminPermissionsHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		permissions, err := svc.ListPermissions(r.Context())
		if err != nil {
			writeAdminError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": permissions})
	}
}

// adminListRolesHandler lists every role with its permissions and the
// number of assigned users. Protected by ROLE_VIEW.
func adminListRolesHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roles, err := svc.ListRoles(r.Context())
		if err != nil {
			writeAdminError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": roles})
	}
}

// adminGetRoleHandler returns a single role with its permissions and user
// count. Protected by ROLE_VIEW.
func adminGetRoleHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathInt64(w, r.PathValue("id"))
		if !ok {
			return
		}
		role, err := svc.GetRoleDetail(r.Context(), id)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, role)
	}
}

// roleCreateRequest is the strict wire shape of POST /api/v1/admin/roles.
type roleCreateRequest struct {
	Code        string   `json:"code"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Priority    int      `json:"priority"`
	Permissions []string `json:"permissions"`
}

// adminCreateRoleHandler creates a role. Protected by CSRF + ROLE_CREATE.
func adminCreateRoleHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "Authentication is required.")
			return
		}
		var req roleCreateRequest
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		role, err := svc.CreateRole(r.Context(), auth.RoleInput{
			Code:        req.Code,
			Name:        req.Name,
			Description: req.Description,
			Priority:    req.Priority,
			Permissions: req.Permissions,
		}, session.UserID)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, role)
	}
}

// roleUpdateRequest is the strict wire shape of PATCH /api/v1/admin/roles/{id}.
// The role code is immutable and rejected as an unknown field.
type roleUpdateRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Priority    int      `json:"priority"`
	Permissions []string `json:"permissions"`
}

// adminUpdateRoleHandler replaces a role's mutable fields and complete
// permission grant set. Protected by CSRF + ROLE_UPDATE.
func adminUpdateRoleHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "Authentication is required.")
			return
		}
		id, ok := pathInt64(w, r.PathValue("id"))
		if !ok {
			return
		}
		var req roleUpdateRequest
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		role, err := svc.UpdateRole(r.Context(), id, auth.RoleInput{
			Name:        req.Name,
			Description: req.Description,
			Priority:    req.Priority,
			Permissions: req.Permissions,
		}, session.UserID)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, role)
	}
}

// adminDeleteRoleHandler deletes a non-system, unassigned role. Protected
// by CSRF + ROLE_DELETE.
func adminDeleteRoleHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "Authentication is required.")
			return
		}
		id, ok := pathInt64(w, r.PathValue("id"))
		if !ok {
			return
		}
		if err := svc.DeleteRole(r.Context(), id, session.UserID); err != nil {
			writeAdminError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// adminSearchUsersHandler performs a paginated, case-insensitive user
// search by display name or exact UUID. Protected by USER_SEARCH. The
// users table carries no PII, so the response exposes only internal UUIDs
// and display names.
func adminSearchUsersHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query().Get("query")
		page, pageOK := queryInt(r, "page", 0)
		size, sizeOK := queryInt(r, "size", 20)
		if !pageOK || !sizeOK {
			WriteProblem(w, http.StatusBadRequest, "Invalid Pagination",
				"The page and size parameters must be non-negative integers.")
			return
		}
		users, total, err := svc.SearchUsers(r.Context(), query, page, size)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		items := make([]map[string]any, 0, len(users))
		for _, user := range users {
			items = append(items, map[string]any{
				"id":           user.ID,
				"display_name": user.DisplayName,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items": items,
			"page":  page,
			"size":  size,
			"total": total,
		})
	}
}

// adminGetUserHandler returns a user's minimal profile, global roles, and
// effective permissions. Protected by USER_VIEW.
func adminGetUserHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUserID(w, r.PathValue("id"))
		if !ok {
			return
		}
		profile, err := svc.Profile(r.Context(), id)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		roles, err := svc.UserRoles(r.Context(), id)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		permissions, err := svc.EffectivePermissions(r.Context(), id)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		roleList := make([]map[string]any, 0, len(roles))
		for _, role := range roles {
			roleList = append(roleList, map[string]any{
				"id":   role.RoleID,
				"code": role.RoleCode,
				"name": role.RoleName,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":           profile.UserID,
			"display_name": profile.DisplayName,
			"roles":        roleList,
			"permissions":  permissions,
		})
	}
}

// userRolesRequest is the strict wire shape of PUT /api/v1/admin/users/{id}/roles.
type userRolesRequest struct {
	RoleIDs []int64 `json:"role_ids"`
}

// adminSetUserRolesHandler replaces the global role assignments of a user.
// Protected by CSRF + USER_ASSIGN_ROLE. Removing the ADMIN role from the
// last remaining admin user is rejected with 409 (anti-lockout).
func adminSetUserRolesHandler(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session, ok := auth.UserFromContext(r.Context())
		if !ok {
			WriteProblem(w, http.StatusUnauthorized, "Unauthorized", "Authentication is required.")
			return
		}
		id, ok := pathUserID(w, r.PathValue("id"))
		if !ok {
			return
		}
		var req userRolesRequest
		if !decodeAdminJSON(w, r, &req) {
			return
		}
		if err := svc.SetUserRoles(r.Context(), id, req.RoleIDs, session.UserID); err != nil {
			writeAdminError(w, err)
			return
		}
		roles, err := svc.UserRoles(r.Context(), id)
		if err != nil {
			writeAdminError(w, err)
			return
		}
		roleList := make([]map[string]any, 0, len(roles))
		for _, role := range roles {
			roleList = append(roleList, map[string]any{
				"id":   role.RoleID,
				"code": role.RoleCode,
				"name": role.RoleName,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"user_id": id,
			"roles":   roleList,
		})
	}
}

// writeAdminError maps RBAC failures onto RFC 9457 responses.
func writeAdminError(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, auth.ErrUserNotFound):
		WriteProblem(w, http.StatusNotFound, "Not Found", "The requested resource does not exist.")
	case errors.Is(err, auth.ErrRoleNotFound):
		WriteProblem(w, http.StatusNotFound, "Not Found", "The requested resource does not exist.")
	case errors.Is(err, auth.ErrRoleCodeExists):
		WriteProblem(w, http.StatusConflict, "Role Code Exists",
			"A role with that code already exists.")
	case errors.Is(err, auth.ErrSystemRole):
		WriteProblem(w, http.StatusConflict, "System Role Protected",
			"Built-in roles cannot be deleted.")
	case errors.Is(err, auth.ErrRoleInUse):
		WriteProblem(w, http.StatusConflict, "Role In Use",
			"The role is still assigned to users. Reassign them first.")
	case errors.Is(err, auth.ErrLastAdmin):
		WriteProblem(w, http.StatusConflict, "Last Admin",
			"The ADMIN role cannot be removed from the last remaining admin user.")
	case errors.Is(err, auth.ErrAdminRoleImmutable):
		WriteProblem(w, http.StatusForbidden, "ADMIN Role Immutable",
			"The built-in ADMIN role is immutable and cannot be renamed, modified, or deleted.")
	case errors.Is(err, auth.ErrUnknownPermission):
		WriteProblem(w, http.StatusBadRequest, "Unknown Permission",
			"One or more permission codes are not part of the catalog.")
	case errors.Is(err, auth.ErrInternal):
		WriteProblem(w, http.StatusInternalServerError, "Internal Server Error",
			"The server encountered an unexpected condition.")
	default:
		// Role code/name/description validation errors and every other
		// input problem.
		WriteProblem(w, http.StatusBadRequest, "Invalid Request",
			"The request payload failed validation.")
	}
}

// decodeAdminJSON decodes a size-bounded, strict JSON request body. It
// reports whether decoding succeeded (the problem response is written
// otherwise).
func decodeAdminJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxAdminBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		WriteProblem(w, http.StatusBadRequest, "Invalid Request Body",
			"The request body must be a single valid JSON object without unknown fields.")
		return false
	}
	if dec.More() {
		WriteProblem(w, http.StatusBadRequest, "Invalid Request Body",
			"The request body must contain a single JSON object.")
		return false
	}
	return true
}

// pathInt64 parses a positive integer path parameter, writing a 400
// problem and returning false when invalid.
func pathInt64(w http.ResponseWriter, raw string) (int64, bool) {
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 {
		WriteProblem(w, http.StatusBadRequest, "Invalid ID",
			"The resource identifier must be a positive integer.")
		return 0, false
	}
	return value, true
}

// pathUserID parses a canonical UUIDv4 path parameter, writing a 400
// problem and returning false when invalid.
func pathUserID(w http.ResponseWriter, raw string) (string, bool) {
	if !domain.IsValidUserID(raw) {
		WriteProblem(w, http.StatusBadRequest, "Invalid ID",
			"The account identifier must be a UUIDv4.")
		return "", false
	}
	return raw, true
}

// queryInt parses an optional non-negative integer query parameter with a
// default, reporting validity.
func queryInt(r *http.Request, name string, defaultValue int) (int, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return defaultValue, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}
