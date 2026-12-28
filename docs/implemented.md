# Implemented Features — `herrcht-metaserver`

Last updated: 2026-12-27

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
- [ ] Subissue 2: Google & Discord OIDC authentication and session management
- [ ] Subissue 3: Schema v2 directory endpoints and community server CRUD
- [ ] Subissue 4: `UP` / `DOWN` voting API
- [ ] Subissue 5: Server comments API and moderation controls
- [ ] Subissue 6: Rate limiting, structured logging, and OpenAPI 3 spec
- [ ] Subissue 7: Dockerfile, CI/CD workflow, and `herrcht-launcher-web` integration