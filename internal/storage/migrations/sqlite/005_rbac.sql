-- 005_rbac.sql — global role-based access control (SQLite).
--
-- Every privileged action is represented by an explicit permission code.
-- Roles group permissions. user_roles holds GLOBAL role assignments
-- (assigned_by records which admin made the change, nullable and kept on
-- user deletion). System roles are protected from deletion/renames at the
-- application layer.
--
-- Seeds are idempotent (INSERT OR IGNORE): the permission catalog, the
-- three built-in system roles (USER, MODERATOR, ADMIN), their permission
-- grants, and a backfill assigning USER to every existing account without
-- any role.
--
-- Note: SQL comments in this runner must not contain semicolons, since
-- statements are split on semicolons before comment stripping.

CREATE TABLE IF NOT EXISTS permissions (
    code        TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    code        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    description TEXT,
    is_system   INTEGER NOT NULL DEFAULT 0,
    priority    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id         INTEGER NOT NULL REFERENCES roles (id) ON DELETE CASCADE,
    permission_code TEXT NOT NULL REFERENCES permissions (code) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_code)
);

CREATE INDEX IF NOT EXISTS idx_role_permissions_role_id ON role_permissions (role_id);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role_id     INTEGER NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    assigned_by INTEGER REFERENCES users (id) ON DELETE SET NULL,
    assigned_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX IF NOT EXISTS idx_user_roles_role_id ON user_roles (role_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON user_roles (user_id);

-- Permission catalog: every privileged action of the service.
INSERT OR IGNORE INTO permissions (code, description) VALUES
    ('ROLE_VIEW', 'View roles and the permission catalog'),
    ('ROLE_CREATE', 'Create roles'),
    ('ROLE_UPDATE', 'Update roles and their permissions'),
    ('ROLE_DELETE', 'Delete roles'),
    ('USER_VIEW', 'View user accounts'),
    ('USER_SEARCH', 'Search user accounts'),
    ('USER_ASSIGN_ROLE', 'Assign and revoke global roles'),
    ('SERVER_CREATE', 'Submit catalog servers'),
    ('SERVER_UPDATE_ANY', 'Update any server'),
    ('SERVER_DELETE_ANY', 'Delete any server'),
    ('SERVER_SET_OFFICIAL', 'Mark servers as official'),
    ('COMMENT_DELETE_ANY', 'Delete any comment');

-- Built-in system roles (stable IDs referenced by the seeds below).
INSERT OR IGNORE INTO roles (id, code, name, description, is_system, priority) VALUES
    (1, 'USER', 'User', 'Default role for every registered account', 1, 0),
    (2, 'MODERATOR', 'Moderator', 'Content moderation and user lookup', 1, 10),
    (3, 'ADMIN', 'Administrator', 'Full catalog administration', 1, 100);

-- Permission grants: USER may submit servers, MODERATOR moderates content
-- and looks users up, ADMIN holds every permission.
INSERT OR IGNORE INTO role_permissions (role_id, permission_code) VALUES
    (1, 'SERVER_CREATE');

INSERT OR IGNORE INTO role_permissions (role_id, permission_code) VALUES
    (2, 'COMMENT_DELETE_ANY'),
    (2, 'USER_VIEW'),
    (2, 'USER_SEARCH');

INSERT OR IGNORE INTO role_permissions (role_id, permission_code)
    SELECT 3, code FROM permissions;

-- Backfill: every existing account without any role becomes USER.
INSERT OR IGNORE INTO user_roles (user_id, role_id, assigned_at)
    SELECT u.id, 1, u.created_at FROM users u
    WHERE NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = u.id);