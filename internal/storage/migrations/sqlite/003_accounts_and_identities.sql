-- 003_accounts_and_identities.sql — internal accounts, provider identities, and refresh tokens (SQLite).
--
-- The users table becomes a pure internal account: an internal ID, an
-- editable display name, and a combinatorial avatar configuration (JSON of
-- catalog part IDs). Provider columns and avatar_url are removed, and no
-- emails, provider tokens, or admin flags are introduced.
--
-- External provider identities move to user_identities. The legacy table
-- guaranteed one row per (provider, provider_user_id), so every legacy
-- user maps to exactly one identity row and the rebuild is 1:1 safe. If
-- child rows existed in servers, the DROP TABLE below would fail on the
-- foreign key check and the whole migration would roll back.
--
-- refresh_tokens stores only the SHA-256 hash of each opaque rotating
-- refresh token, never the plaintext token.
--
-- Note: SQL comments in this runner must not contain semicolons, since
-- statements are split on semicolons before comment stripping.

-- Capture the legacy provider identities before the users rebuild. The
-- old users table is dropped below, and with foreign keys enabled the
-- drop performs an implicit delete that would cascade into any table
-- referencing it, so the identity data is staged in a foreign-key-free
-- helper table first.
CREATE TABLE user_identities_legacy (
    user_id          INTEGER NOT NULL,
    provider         TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    created_at       TEXT NOT NULL
);

INSERT INTO user_identities_legacy (user_id, provider, provider_user_id, created_at)
    SELECT id, provider, provider_user_id, created_at FROM users;

CREATE TABLE users_v3 (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    display_name  TEXT NOT NULL,
    avatar_config TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO users_v3 (id, display_name, avatar_config, created_at, updated_at)
    SELECT id,
           CASE WHEN TRIM(display_name) = '' THEN 'Explorer' ELSE SUBSTR(TRIM(display_name), 1, 40) END,
           '{"background":"aurora","head":"circle","eyes":"happy","mouth":"smile","headgear":"none","accent":"teal"}',
           created_at, created_at
    FROM users;

DROP TABLE users;

ALTER TABLE users_v3 RENAME TO users;

CREATE TABLE user_identities (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider         TEXT NOT NULL CHECK (provider IN ('google', 'discord')),
    provider_user_id TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (provider, provider_user_id),
    UNIQUE (user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_user_identities_user_id ON user_identities (user_id);

-- Restore the staged legacy identities onto the rebuilt schema. The
-- legacy UNIQUE(provider, provider_user_id) guarantee maps 1:1 onto the
-- new unique constraints, so no conflicts are possible here.
INSERT INTO user_identities (user_id, provider, provider_user_id, created_at)
    SELECT user_id, provider, provider_user_id, created_at FROM user_identities_legacy;

DROP TABLE user_identities_legacy;

CREATE TABLE refresh_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TEXT NOT NULL,
    revoked_at  TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens (user_id);