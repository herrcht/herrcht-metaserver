-- 006_uuid_users.sql — UUIDv4 user identifiers (SQLite).
--
-- Converts users.id from a sequential integer to a UUIDv4 string and
-- rewrites every table that references users so foreign keys keep
-- pointing at the same accounts. Existing rows receive freshly generated
-- v4 UUIDs through a temporary mapping table and related rows are
-- remapped in the same transaction. SQLite cannot change a column type
-- in place, so the affected tables are rebuilt and swapped while
-- foreign-key checks are deferred until commit.
--
-- Note: SQL comments in this runner must not contain semicolons, since
-- statements are split on semicolons before comment stripping.

PRAGMA defer_foreign_keys = ON;

CREATE TABLE user_uuid_map (
    old_id INTEGER PRIMARY KEY,
    new_id TEXT NOT NULL UNIQUE
);

INSERT INTO user_uuid_map (old_id, new_id)
    SELECT id,
           lower(hex(randomblob(4))) || '-' ||
           lower(hex(randomblob(2))) || '-4' ||
           substr(lower(hex(randomblob(2))), 2) || '-' ||
           substr('89ab', (random() & 3) + 1, 1) ||
           substr(lower(hex(randomblob(2))), 2) || '-' ||
           lower(hex(randomblob(6)))
    FROM users;

CREATE TABLE users_v6 (
    id                TEXT PRIMARY KEY,
    display_name      TEXT NOT NULL,
    avatar_config     TEXT NOT NULL,
    theme_preference  TEXT NOT NULL DEFAULT 'system' CHECK (theme_preference IN ('light', 'dark', 'system')),
    preferred_language TEXT NOT NULL DEFAULT 'en',
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO users_v6 (id, display_name, avatar_config, theme_preference, preferred_language, created_at, updated_at)
    SELECT m.new_id, u.display_name, u.avatar_config, u.theme_preference, u.preferred_language, u.created_at, u.updated_at
    FROM users u JOIN user_uuid_map m ON m.old_id = u.id;

CREATE TABLE user_identities_v6 (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          TEXT NOT NULL REFERENCES users_v6 (id) ON DELETE CASCADE,
    provider         TEXT NOT NULL CHECK (provider IN ('google', 'discord')),
    provider_user_id TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (provider, provider_user_id),
    UNIQUE (user_id, provider)
);

INSERT INTO user_identities_v6 (id, user_id, provider, provider_user_id, created_at)
    SELECT ui.id, m.new_id, ui.provider, ui.provider_user_id, ui.created_at
    FROM user_identities ui JOIN user_uuid_map m ON m.old_id = ui.user_id;

CREATE TABLE refresh_tokens_v6 (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     TEXT NOT NULL REFERENCES users_v6 (id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TEXT NOT NULL,
    revoked_at  TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO refresh_tokens_v6 (id, user_id, token_hash, expires_at, revoked_at, created_at)
    SELECT rt.id, m.new_id, rt.token_hash, rt.expires_at, rt.revoked_at, rt.created_at
    FROM refresh_tokens rt JOIN user_uuid_map m ON m.old_id = rt.user_id;

CREATE TABLE user_roles_v6 (
    user_id     TEXT NOT NULL REFERENCES users_v6 (id) ON DELETE CASCADE,
    role_id     INTEGER NOT NULL REFERENCES roles (id) ON DELETE RESTRICT,
    assigned_by TEXT REFERENCES users_v6 (id) ON DELETE SET NULL,
    assigned_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (user_id, role_id)
);

INSERT INTO user_roles_v6 (user_id, role_id, assigned_by, assigned_at)
    SELECT m.new_id, ur.role_id, ab.new_id, ur.assigned_at
    FROM user_roles ur
    JOIN user_uuid_map m ON m.old_id = ur.user_id
    LEFT JOIN user_uuid_map ab ON ab.old_id = ur.assigned_by;

CREATE TABLE servers_v6 (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id          TEXT NOT NULL REFERENCES users_v6 (id) ON DELETE CASCADE,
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

INSERT INTO servers_v6 (id, owner_id, name, base_url, region, languages_json, descriptions_json, tags_json, official, created_at, updated_at)
    SELECT s.id, m.new_id, s.name, s.base_url, s.region, s.languages_json, s.descriptions_json, s.tags_json, s.official, s.created_at, s.updated_at
    FROM servers s JOIN user_uuid_map m ON m.old_id = s.owner_id;

CREATE TABLE server_votes_v6 (
    server_id  INTEGER NOT NULL REFERENCES servers_v6 (id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users_v6 (id) ON DELETE CASCADE,
    value      INTEGER NOT NULL CHECK (value IN (-1, 1)),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (server_id, user_id)
);

INSERT INTO server_votes_v6 (server_id, user_id, value, updated_at)
    SELECT sv.server_id, m.new_id, sv.value, sv.updated_at
    FROM server_votes sv JOIN user_uuid_map m ON m.old_id = sv.user_id;

CREATE TABLE server_comments_v6 (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id  INTEGER NOT NULL REFERENCES servers_v6 (id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users_v6 (id) ON DELETE CASCADE,
    body       TEXT NOT NULL,
    deleted_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO server_comments_v6 (id, server_id, user_id, body, deleted_at, created_at)
    SELECT sc.id, sc.server_id, m.new_id, sc.body, sc.deleted_at, sc.created_at
    FROM server_comments sc JOIN user_uuid_map m ON m.old_id = sc.user_id;

DROP TABLE server_comments;
DROP TABLE server_votes;
DROP TABLE servers;
DROP TABLE user_roles;
DROP TABLE refresh_tokens;
DROP TABLE user_identities;
DROP TABLE users;

ALTER TABLE users_v6 RENAME TO users;
ALTER TABLE servers_v6 RENAME TO servers;
ALTER TABLE user_identities_v6 RENAME TO user_identities;
ALTER TABLE refresh_tokens_v6 RENAME TO refresh_tokens;
ALTER TABLE user_roles_v6 RENAME TO user_roles;
ALTER TABLE server_votes_v6 RENAME TO server_votes;
ALTER TABLE server_comments_v6 RENAME TO server_comments;

CREATE INDEX IF NOT EXISTS idx_user_identities_user_id ON user_identities (user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_role_id ON user_roles (role_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON user_roles (user_id);
CREATE INDEX IF NOT EXISTS idx_servers_created_at ON servers (created_at);
CREATE INDEX IF NOT EXISTS idx_servers_owner_id ON servers (owner_id);
CREATE INDEX IF NOT EXISTS idx_server_comments_server_id ON server_comments (server_id, created_at);

DROP TABLE user_uuid_map;
