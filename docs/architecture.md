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
  auth/              # OIDC providers (Google, Discord), PKCE, encrypted
                     #   stateless session cookies, JWT/JWKS validation, CSRF
  web/               # Minimal server-rendered UI (html/template + embed.FS)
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

* **Auth (stateless — see below):**
* `GET /api/v1/auth/{provider}/login` (`google` | `discord`, optional validated `return_to`)
* `GET /api/v1/auth/{provider}/callback`
* `POST /api/v1/auth/logout` (CSRF-protected; best-effort provider revocation)
* `GET /api/v1/auth/me` (minimal profile: `id`, `provider`, `display_name`, `avatar_url`)

### Stateless Authentication

* **No server-side sessions:** provider tokens (`id_token`/`access_token`/`refresh_token`) never touch the database. They live exclusively in encrypted (AES-256-GCM, HKDF-derived key from `SESSION_SECRET`), signed HTTP-only cookies.
* **Flows:** Authorization Code Flow with PKCE (`S256`), `state`, and `nonce` (Google OIDC) stored in a short-lived encrypted transaction cookie. Google id_tokens are verified locally (JWKS signature, `iss`, `aud`, `exp`, `nonce`); `email_verified == true` and Discord `verified == true` are enforced before any user is created or cookie issued.
* **Revocation:** revoked/expired grants fail at the next refresh; auth cookies are cleared and the request is answered as unauthenticated (`401` problem+json on API routes, `302` to `/login` for HTML navigations).
* **CSRF:** state-changing endpoints validate `Origin`/`Referer` against an allowlist (CORS origins + `PUBLIC_BASE_URL` origin + same-host) or fall back to a double-submit `X-CSRF-Token` header mirrored from the non-HttpOnly `metaserver_csrf` cookie.
* **Web UI:** a minimal server-rendered UI (`/` and `/login`, `html/template` + `embed.FS`) exercises the flow in the browser; it renders only the minimal profile and never tokens.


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

* `users` (id, provider, provider_user_id — unique `(provider, provider_user_id)`, display_name, avatar_url nullable, created_at, updated_at) — minimal profile only: no emails, provider tokens, or admin flags.
* `servers` (id, owner_id, name, base_url, region, languages_json, descriptions_json, tags_json, official, created_at, updated_at)
* `server_votes` (server_id, user_id, value, updated_at — unique `(server_id, user_id)`)
* `server_comments` (id, server_id, user_id, body, deleted_at, created_at)

> The former `sessions` table was dropped by migration `002_stateless_auth`: authentication is stateless and sessions live exclusively in encrypted HTTP-only cookies.

## Security Baseline

* Authorization Code Flow with PKCE (`S256`), `state`, and `nonce`.
* Encrypted (AES-256-GCM) HTTP-only auth cookies with configurable `Secure` and `SameSite` + CSRF protection (origin/referer allowlist or double-submit token) for state-changing endpoints.
* Parameterized SQL queries only; strict CORS allowlist (never `*` with credentials).
* Per-IP and per-user rate limiting on auth, server submission, votes, and comments.
* Zero-PII structured JSON logging; raw tokens, cookies, `code`, `state`, `nonce`, and `refresh_token` are never logged.
* Errors returned in RFC 9457 (`application/problem+json`) format.