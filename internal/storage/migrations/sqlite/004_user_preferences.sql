-- 004_user_preferences.sql — UI preferences on internal accounts (SQLite).
--
-- Adds the theme preference (light, dark, system — enforced by a CHECK
-- constraint because the set is fixed) and the preferred language to the
-- users table. The language has no CHECK constraint on purpose: the i18n
-- registry is extensible, so new languages are validated at the
-- application layer without a schema migration.
--
-- ALTER TABLE ADD COLUMN with a non-null default backfills every existing
-- row ('system' / 'en'), so no separate backfill statement is needed.
--
-- Note: SQL comments in this runner must not contain semicolons, since
-- statements are split on semicolons before comment stripping.

ALTER TABLE users ADD COLUMN theme_preference TEXT NOT NULL DEFAULT 'system' CHECK (theme_preference IN ('light', 'dark', 'system'));

ALTER TABLE users ADD COLUMN preferred_language TEXT NOT NULL DEFAULT 'en';