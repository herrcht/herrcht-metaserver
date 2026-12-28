# Architecture — `herrcht-metaserver` (Go Rewrite)

## Purpose
`herrcht-metaserver` is the federated discovery and community catalog service for the Herrcht ecosystem. It serves public game server listings to `herrcht-client` (Flutter) and `herrcht-launcher-web` (React), and adds community server submission, `UP`/`DOWN` voting, and comments.

> **Authority Boundary:** The metaserver holds **no authority** over game server accounts, worlds, or economies. OIDC identities exist solely for managing catalog entries, votes, and comments.

## Target Layout
```text
cmd/
  metaserver/        # Application entrypoint & graceful shutdown
internal/
  config/            # Environment-based configuration & validation
  domain/            # Core structs, Schema v2 validation rules
  storage/           # DB connection, migrations, repositories (SQLite / PostgreSQL)
  auth/              # OIDC providers (Google, Discord), PKCE, sessions, CSRF
  http/              # Router, middleware (CORS, rate limit, security headers), handlers
docs/
  architecture.md    # Target architecture and contracts
  implemented.md     # Living record of implemented features

```

## Core Contracts

### Public Schema v2 Compatibility

* `GET /servers.json` (optional query params: `lang`, `region`, `tag`)
* Returns `schemaVersion: 2`, `generatedAt`, `count`, `availableLocales`, and `servers[]` with `description`, `descriptions`, and canonical `tags`.
* `GET /healthz` / `GET /readyz` for container probes.

### REST API (`/api/v1`)

* **Auth:**
* `GET /api/v1/auth/{provider}/login` (`google` | `discord`)
* `GET /api/v1/auth/{provider}/callback`
* `POST /api/v1/auth/logout`
* `GET /api/v1/auth/me`


* **Servers:**
* `GET /api/v1/servers` (paginated, sortable by `score`, `name`, `newest`)
* `GET /api/v1/servers/{id}`
* `POST /api/v1/servers` (authenticated; `official` reserved for admins)
* `PATCH /api/v1/servers/{id}` (owner or admin)
* `DELETE /api/v1/servers/{id}` (owner or admin)


* **Votes:**
* `PUT /api/v1/servers/{id}/vote` (`{"value": 1}` or `{"value": -1}`)
* `DELETE /api/v1/servers/{id}/vote`


* **Comments:**
* `GET /api/v1/servers/{id}/comments`
* `POST /api/v1/servers/{id}/comments` (authenticated)
* `DELETE /api/v1/servers/{id}/comments/{commentId}` (author, server owner, or admin)

## Database Tables

* `users` (id, provider, subject_id, display_name, avatar_url, is_admin, created_at)
* `sessions` (id, user_id, expires_at, created_at)
* `servers` (id, owner_id, name, base_url, region, languages_json, descriptions_json, tags_json, official, created_at, updated_at)
* `server_votes` (server_id, user_id, value, updated_at — unique `(server_id, user_id)`)
* `server_comments` (id, server_id, user_id, body, deleted_at, created_at)

## Security Baseline

* Authorization Code Flow with PKCE, `state`, and `nonce`.
* HTTP-only session cookies with configurable `Secure` and `SameSite` + CSRF protection for browser origins.
* Parameterized SQL queries only; strict CORS allowlist (never `*` with credentials).
* Per-IP and per-user rate limiting on auth, server submission, votes, and comments.
* Zero-PII structured JSON logging.
* Errors returned in RFC 9457 (`application/problem+json`) format.