# Implemented Features — `herrcht-metaserver`

Last updated: 2026-12-28

## Repository & Governance Baseline
- Legacy static `servers.json` (Schema v2) frozen for `0.4.x` compatibility and served externally at `https://meta.fgd-sys.site/servers.json`.
- `README.md` updated to announce the Go rewrite and future community registration page at `https://herrcht.fgd-sys.site/`.
- Project standards added: `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`.
- Security tooling configured: Dependabot alerts, Dependabot security updates, Private Vulnerability Reporting, and CodeQL workflow for Go.
- Agent documentation initialized: `AGENTS.md`, `docs/architecture.md`, `docs/implemented.md`, and `.opencode/skills/git-workflow/SKILL.md`.

## Go Service (Rewrite in Progress)
- [x] Subissue 1: Go project scaffold, config, DB schema & migrations, `/healthz`, `/readyz`
  - Go module `github.com/herrcht/herrcht-metaserver` (Go 1.23+) with layout `cmd/metaserver/` and `internal/{config,domain,storage,http}`.
  - `cmd/metaserver`: entrypoint with graceful shutdown on `SIGINT`/`SIGTERM` and HTTP server timeouts (read header/read/write/idle).
  - `internal/config`: environment loader with validation and local defaults (`HTTP_ADDR`, `PUBLIC_BASE_URL`, `DB_DRIVER`, `DB_DSN`, `CORS_ALLOWED_ORIGINS`, `OIDC_GOOGLE_CLIENT_ID`/`OIDC_GOOGLE_CLIENT_SECRET`, `OIDC_DISCORD_CLIENT_ID`/`OIDC_DISCORD_CLIENT_SECRET`, `ADMIN_ALLOWLIST`, `APP_ENV`); production enforces HTTPS `PUBLIC_BASE_URL` and an explicit, non-wildcard CORS allowlist; OIDC client credentials must always be set as ID+secret pairs (empty disables a provider; consumed by Subissue 2).
  - `internal/domain`: `User`, `Session`, `Server`, `Vote`, `Comment` structs plus Schema v2 validation helpers (canonical tags, multilingual descriptions, language codes, vote values, name, base URL with HTTPS/private-IP rules).
  - `internal/storage`: `database/sql` opener for SQLite (pure-Go `modernc.org/sqlite`) and PostgreSQL (`pgx`), plus embedded idempotent SQL migration runner (`schema_migrations` bookkeeping table, transactional application).
  - `internal/storage/migrations/001_init` (dialect-specific SQLite/PostgreSQL): `users` (unique `(provider, subject_id)`), `sessions`, `servers`, `server_votes` (PK `(server_id, user_id)`, `CHECK value IN (-1, 1)`), `server_comments`, with supporting indexes. Migrations run automatically on startup.
  - `internal/http`: stdlib `ServeMux` router with middleware chain (request ID, structured zero-PII JSON logging via `log/slog`, panic recovery, security headers, strict CORS allowlist).
  - Endpoints: `GET /healthz` → `200 {"status":"ok"}`; `GET /readyz` → database ping, `200 {"status":"ready"}` or `503`; unknown routes return RFC 9457 `application/problem+json`.
  - Tests for `internal/config`, `internal/domain`, `internal/storage` (migration idempotency, readiness, constraints), and HTTP handlers (`/healthz`, `/readyz`, CORS, recovery).
  - Tooling: `.gitignore` for Go artifacts/local DBs, `.env.example` with documented variables, `docker-compose.dev.yml` (PostgreSQL 17 dev database with persistent volume and `pg_isready` healthcheck), and local development instructions in `README.md`.
- [x] Subissue 2: Stateless OIDC/OAuth2 authentication (Google & Discord) with encrypted HTTP-only cookies
  - **Schema cleanup:** migration `002_stateless_auth` (SQLite + PostgreSQL) drops the `sessions` table and rebuilds `users` to the minimal profile — `id`, `provider`, `provider_user_id` (UNIQUE `(provider, provider_user_id)`), `display_name`, nullable `avatar_url`, `created_at`, `updated_at`. No emails, provider tokens, or admin flags are stored; legacy rows are migrated (empty avatars normalize to NULL).
  - `internal/storage`: `UserRepository` with dialect-portable upsert (`ON CONFLICT ... DO UPDATE`) and `GetByID`; timestamps handled for both SQLite TEXT and PostgreSQL TIMESTAMPTZ.
  - `internal/auth`: full Authorization Code Flow with PKCE (`S256`), `state`, and `nonce` (Google OIDC) in a short-lived encrypted transaction cookie. Google id_tokens are verified locally (JWKS signature via a cached key set, `iss`, `aud`, `exp`, `nonce`); `email_verified == true` is required. Discord exchanges the code, fetches `GET /users/@me`, and requires `verified == true` — unverified accounts fail before any user is created or cookie issued (`/login?error=unverified_account`).
  - **Stateless sessions:** `id_token`/`access_token`/`refresh_token` never touch the database; they are sealed with AES-256-GCM (HKDF-SHA256 key derived from `SESSION_SECRET`/`AUTH_COOKIE_SECRET`) into HTTP-only cookies (`metaserver_session`, `metaserver_oauth_tx`). A non-HttpOnly `metaserver_csrf` cookie supports the double-submit pattern.
  - **Endpoints:** `GET /api/v1/auth/{provider}/login` (validates provider + `return_to` as a relative internal path — open redirects rejected), `GET /api/v1/auth/{provider}/callback` (state/PKCE/nonce validation, user upsert, cookie issuance, redirect back), `POST /api/v1/auth/logout` (CSRF-protected, best-effort provider revocation), `GET /api/v1/auth/me` (minimal profile, `401` problem+json when unauthenticated).
  - **Middleware & refresh:** auth middleware decrypts/validates the session cookie, checks Google id_token signatures locally or Discord expiry, transparently refreshes expired/stale grants (configurable `AUTH_REFRESH_INTERVAL` margin), and rotates the cookie. Revoked or failed refreshes clear all auth cookies and answer `401` (or `302` to `/login` for HTML navigations). Tokens, cookies, `code`, `state`, `nonce`, and `refresh_token` are never logged.
  - **CSRF:** reusable `auth.CSRF` middleware for state-changing endpoints validates `Origin`/`Referer` against an allowlist (CORS origins + `PUBLIC_BASE_URL` origin + same-host) or falls back to a constant-time double-submit `X-CSRF-Token` check; wired onto `POST /api/v1/auth/logout` and reusable for future vote/comment routes.
  - **Config:** `SESSION_SECRET` (or `AUTH_COOKIE_SECRET` fallback; required in production, ephemeral in development), `COOKIE_SECURE` (defaults to true in production), `COOKIE_SAMESITE` (default `Lax`; `None` requires `Secure`), `AUTH_REFRESH_INTERVAL` (default `30m`).
  - **Minimal web UI:** server-rendered `GET /` and `GET /login` pages (`html/template` + `embed.FS`, no build step) to exercise the flow in the browser: profile + logout button (CSRF meta tag) when authenticated, provider buttons with `return_to` propagation, disabled state for unconfigured providers, and friendly `?error=` messages (raw values are never reflected). Templates auto-escape; no tokens are ever rendered.
  - Tests: encrypted cookie round-trip/tamper/wrong-key, RFC 7636 PKCE vectors, JWT/JWKS validation (signature, `iss`/`aud`/`exp`/`nonce`, `alg` confusion, unknown kid), fake Google/Discord provider servers (verified/unverified, refresh, revocation), full HTTP login/logout/`/me` flows, CSRF enforcement, legacy-schema migration, users upsert semantics, and web UI rendering.
- [ ] Subissue 3: Schema v2 directory endpoints and community server CRUD
- [ ] Subissue 4: `UP` / `DOWN` voting API
- [ ] Subissue 5: Server comments API and moderation controls
- [ ] Subissue 6: Rate limiting, structured logging, and OpenAPI 3 spec
- [ ] Subissue 7: Dockerfile, CI/CD workflow, and `herrcht-launcher-web` integration