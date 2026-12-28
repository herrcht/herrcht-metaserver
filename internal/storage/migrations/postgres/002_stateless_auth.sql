-- 002_stateless_auth.sql — stateless OIDC authentication cleanup (PostgreSQL).
--
-- Authentication is stateless: sessions live exclusively in encrypted,
-- signed HTTP-only cookies, so the server-side `sessions` table is dropped.
-- The `users` table is trimmed to the minimal profile required to label
-- catalog content: provider identity, display name, and avatar only. No
-- emails, provider tokens, or admin flags are stored.

DROP TABLE IF EXISTS sessions;

ALTER TABLE users RENAME COLUMN subject_id TO provider_user_id;
ALTER TABLE users DROP COLUMN IF EXISTS is_admin;
ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE users ALTER COLUMN avatar_url DROP NOT NULL;

-- Normalize legacy empty avatar strings to NULL.
UPDATE users SET avatar_url = NULL WHERE avatar_url = '';