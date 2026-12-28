-- 002_stateless_auth.sql — stateless OIDC authentication cleanup (SQLite).
--
-- Authentication is stateless: sessions live exclusively in encrypted,
-- signed HTTP-only cookies, so the server-side `sessions` table is dropped.
-- The `users` table is trimmed to the minimal profile required to label
-- catalog content: provider identity, display name, and avatar only. No
-- emails, provider tokens, or admin flags are stored.
--
-- The users table is rebuilt because SQLite cannot relax a column's
-- NOT NULL constraint or drop columns together with a rename in a single
-- ALTER statement. The rebuild is safe here because no deployed database
-- has catalog content yet. If child rows existed, the DROP TABLE below
-- would fail on the foreign key check and the whole migration would roll
-- back.
--
-- Note: SQL comments in this runner must not contain semicolons, since
-- statements are split on semicolons before comment stripping.

DROP TABLE IF EXISTS sessions;

CREATE TABLE users_v2 (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    provider         TEXT NOT NULL CHECK (provider IN ('google', 'discord')),
    provider_user_id TEXT NOT NULL,
    display_name     TEXT NOT NULL DEFAULT '',
    avatar_url       TEXT,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (provider, provider_user_id)
);

INSERT INTO users_v2 (id, provider, provider_user_id, display_name, avatar_url, created_at, updated_at)
    SELECT id, provider, subject_id, display_name, NULLIF(avatar_url, ''), created_at, created_at
    FROM users;

DROP TABLE users;

ALTER TABLE users_v2 RENAME TO users;