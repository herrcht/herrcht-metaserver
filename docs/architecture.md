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
  auth/              # OIDC providers (Google, Discord), PKCE, internal HS256
                     #   access JWTs, rotating refresh tokens, JWKS validation,
                     #   CSRF, account/linking service methods
  avatar/            # Deterministic combinatorial SVG avatar catalog + renderer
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

* **Auth (internal accounts — see below):**
* `GET /api/v1/auth/{provider}/login` (`google` | `discord`, optional validated `return_to`)
* `GET /api/v1/auth/{provider}/link` (authenticated; attaches an external identity to the current account)
* `GET /api/v1/auth/{provider}/callback` (completes both `login` and `link` transactions)
* `POST /api/v1/auth/logout` (CSRF-protected; revokes the current refresh token)
* `GET /api/v1/auth/me` (`id`, `display_name`, `avatar_config`, `avatar_url`, `linked_providers`)
* **Account management:**
* `PATCH /api/v1/account` (CSRF-protected; updates `display_name` and/or `avatar_config`)
* `DELETE /api/v1/account` (CSRF-protected; deletes the account, cascades identities and refresh tokens, clears cookies, `204`)
* `DELETE /api/v1/account/identities/{provider}` (CSRF-protected; refuses to unlink the last identity with `409`)
* **Avatars:**
* `GET /api/v1/avatars/preview` (query params; renders a catalog configuration as `image/svg+xml`)
* `GET /api/v1/avatars/{userID}` (renders the account's stored avatar)

### Authentication (Internal Accounts + JWT)

* **Internal accounts:** OIDC providers are used strictly during the OAuth callback to prove an external identity (`email_verified == true` for Google, `verified == true` for Discord; the Discord `identify email` scope is kept because Discord only populates `verified` when `email` is granted — the address itself is never stored, returned, or logged). Provider tokens (`id_token`/`access_token`/`refresh_token`) are discarded immediately after the profile is extracted: they never touch the database or the cookies.
* **Cross-provider identity linking:** `user_identities` links any number of providers (at most one per provider) to one internal account. `UNIQUE(provider, provider_user_id)` guarantees an external identity belongs to at most one account; `UNIQUE(user_id, provider)` guarantees one link per provider. Unlinked logins register a new account (random combinatorial avatar, provider display name sanitized against the account charset); authenticated `/link` flows reject `identity_already_linked` / `provider_already_linked` without modifying anything, and unlinking the last identity is refused (`409`) so accounts can never be orphaned.
* **Internal session credentials (HTTP-only cookies, configurable `Secure`/`SameSite`):**
  * `metaserver_access` — short-lived (15m) HS256 JWT signed with a key HKDF-derived (purpose-separated) from `SESSION_SECRET`; minimal claims (`sub` = internal user ID, `iat`, `exp`, `iss`).
  * `metaserver_refresh` — opaque 32-byte base64url token (30d TTL); only its SHA-256 hash is stored in `refresh_tokens`.
* **Transparent rotation:** when the access JWT is expired/missing/invalid and a valid, unrevoked refresh token is present, the refresh row is revoked, a fresh pair is issued, and the request continues. Revoked/expired/unknown refresh tokens clear all auth cookies and answer `401` (or `302` to `/login` for HTML navigations). Logout revokes the current refresh token immediately; account deletion is enforced immediately on every authenticated request (the middleware verifies the account still exists, even while an access JWT is technically unexpired).
* **CSRF:** state-changing endpoints validate `Origin`/`Referer` against an allowlist (CORS origins + `PUBLIC_BASE_URL` origin + same-host) or fall back to a double-submit `X-CSRF-Token` header mirrored from the non-HttpOnly `metaserver_csrf` cookie.
* **Web UI:** a minimal server-rendered UI (`/`, `/login`, `/account`, `html/template` + `embed.FS`) exercises the flow in the browser: profile + avatar editor + linked-provider management + account deletion. It never renders tokens.

### Combinatorial SVG Avatars (`internal/avatar`)

* No file uploads and no external provider avatar URLs: an avatar is a JSON selection of one part per category (background, head, eyes, mouth, headgear, accent) from a fixed server-side catalog (96,768 combinations).
* Configurations are strictly validated on write (unknown keys/values rejected, client input never echoed in errors); rendering emits only catalog constants, so injection is structurally impossible.
* `GET /api/v1/avatars/preview` and `GET /api/v1/avatars/{userID}` serve `image/svg+xml` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` and safe caching headers.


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

* `users` (id, display_name — validated length/charset, avatar_config — JSON catalog selection, created_at, updated_at) — internal account only: no provider columns, no emails, no provider tokens, no admin flags.
* `user_identities` (id, user_id → users ON DELETE CASCADE, provider ∈ {google, discord}, provider_user_id, created_at — unique `(provider, provider_user_id)`, unique `(user_id, provider)`).
* `refresh_tokens` (id, user_id → users ON DELETE CASCADE, token_hash — UNIQUE SHA-256 hex of the opaque refresh token, never plaintext, expires_at, revoked_at nullable, created_at).
* `servers` (id, owner_id, name, base_url, region, languages_json, descriptions_json, tags_json, official, created_at, updated_at)
* `server_votes` (server_id, user_id, value, updated_at — unique `(server_id, user_id)`)
* `server_comments` (id, server_id, user_id, body, deleted_at, created_at)

> Migration history: `001_init` created the original profile-based schema; `002_stateless_auth` dropped `sessions` and trimmed `users` to the stateless-auth minimal profile; `003_accounts_and_identities` rebuilt `users` into pure internal accounts, added `user_identities` and `refresh_tokens`, and backfilled legacy rows (one identity each, default avatar configuration, empty display names normalized to `Explorer`).

## Security Baseline

* Authorization Code Flow with PKCE (`S256`), `state`, and `nonce`; Google id_tokens verified locally (JWKS signature, `iss`, `aud`, `exp`, `nonce`); provider tokens discarded after the callback.
* Internal HTTP-only cookies (`metaserver_access` HS256 JWT + opaque `metaserver_refresh`, SHA-256-hashed at rest) with configurable `Secure` and `SameSite` + CSRF protection (origin/referer allowlist or double-submit token) for state-changing endpoints.
* Parameterized SQL queries only; strict CORS allowlist (never `*` with credentials).
* Per-IP and per-user rate limiting on auth, server submission, votes, and comments.
* Zero-PII structured JSON logging; raw tokens, cookies, `code`, `state`, `nonce`, and `refresh_token` are never logged. Caller-supplied values (avatar parts, display names) are never echoed into error messages.
* Avatar SVGs are rendered exclusively from catalog constants and served with a strict `default-src 'none'` CSP.
* Errors returned in RFC 9457 (`application/problem+json`) format.