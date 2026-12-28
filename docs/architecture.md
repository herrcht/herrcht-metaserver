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
* `GET /api/v1/auth/me` (`id`, `display_name`, `avatar_config`, `avatar_url`, `linked_providers`, `theme_preference`, `preferred_language`)
* **Account management:**
* `PATCH /api/v1/account` (CSRF-protected; updates `display_name`, `avatar_config`, `theme_preference`, and/or `preferred_language`)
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

### UI Preferences, Theming & i18n

* **Preferences (migration `004_user_preferences`):** `users.theme_preference` (`'light' | 'dark' | 'system'`, NOT NULL DEFAULT `'system'`, CHECK-enforced — the mode set is fixed) and `users.preferred_language` (NOT NULL DEFAULT `'en'`; deliberately **not** CHECK-constrained because the language registry is extensible — new languages need no migration). Column defaults backfill every existing row.
* **Resolution order (server-side rendering):** authenticated database preference → `?lang=` query parameter (validated, persisted to the preference cookie) → preference cookies (`metaserver_lang`, `metaserver_theme`; non-HttpOnly, non-secret) → `Accept-Language` (q-values and region fallback) → defaults (`en`, `system`). Invalid values are ignored at every step.
* **Sync strategy:** unauthenticated users keep theme/language in `localStorage` plus the preference cookies (the cookies make SSR render the right HTML with no flash); an inline pre-paint `<script>` applies the stored anonymous theme before first paint. Authenticated pages render database preferences authoritatively (no localStorage override) and sync them back to `localStorage` on load; changing a preference in the UI updates `localStorage`/cookies immediately and persists via `PATCH /api/v1/account`.
* **Theming:** semantic CSS custom properties (`--bg`, `--surface`, `--text`, `--muted`, `--border`, `--primary`, `--error`, `--success`) defined for light and dark palettes; `data-theme="light"|"dark"` on `<html>` selects explicitly, `system` (or no attribute) follows `prefers-color-scheme`.
* **i18n (`internal/i18n`):** an extensible registry of embedded JSON message catalogs (`en`, `pt`). Adding a language = adding one catalog file. Resolution validates every candidate against the registry; missing keys fall back to the default catalog and finally to the key itself. All server-rendered strings (navigation, forms, provider linking, error messages like `unverified_account` / `identity_already_linked` / `provider_already_linked`, theme/language labels) are translated; `<html lang>` reflects the active locale. API problem+json responses remain English (machine contract).
* **Responsive stylesheet (`internal/web/static/style.css`):** all base/shared styles live outside media queries; each `@media` block contains only its range's overrides. Fractional upper bounds (`.98px`) prevent overlap on fractional-DPI/zoomed viewports. Breakpoints: mobile `max-width: 575.98px`, small-tablet gap fill `576px–767.98px`, tablet `768px–991.98px`, desktop `992px–1199.98px`, extra large `min-width: 1200px`. Shared behavior lives in `internal/web/static/app.js` (vanilla JS, zero build step).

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

* `users` (id, display_name — validated length/charset, avatar_config — JSON catalog selection, theme_preference — CHECK light/dark/system, preferred_language — validated against the i18n registry, created_at, updated_at) — internal account only: no provider columns, no emails, no provider tokens, no admin flags.
* `user_identities` (id, user_id → users ON DELETE CASCADE, provider ∈ {google, discord}, provider_user_id, created_at — unique `(provider, provider_user_id)`, unique `(user_id, provider)`).
* `refresh_tokens` (id, user_id → users ON DELETE CASCADE, token_hash — UNIQUE SHA-256 hex of the opaque refresh token, never plaintext, expires_at, revoked_at nullable, created_at).
* `servers` (id, owner_id, name, base_url, region, languages_json, descriptions_json, tags_json, official, created_at, updated_at)
* `server_votes` (server_id, user_id, value, updated_at — unique `(server_id, user_id)`)
* `server_comments` (id, server_id, user_id, body, deleted_at, created_at)

> Migration history: `001_init` created the original profile-based schema; `002_stateless_auth` dropped `sessions` and trimmed `users` to the stateless-auth minimal profile; `003_accounts_and_identities` rebuilt `users` into pure internal accounts, added `user_identities` and `refresh_tokens`, and backfilled legacy rows (one identity each, default avatar configuration, empty display names normalized to `Explorer`); `004_user_preferences` added the `theme_preference` and `preferred_language` columns (defaults backfill every existing row).

## Security Baseline

* Authorization Code Flow with PKCE (`S256`), `state`, and `nonce`; Google id_tokens verified locally (JWKS signature, `iss`, `aud`, `exp`, `nonce`); provider tokens discarded after the callback.
* Internal HTTP-only cookies (`metaserver_access` HS256 JWT + opaque `metaserver_refresh`, SHA-256-hashed at rest) with configurable `Secure` and `SameSite` + CSRF protection (origin/referer allowlist or double-submit token) for state-changing endpoints.
* Parameterized SQL queries only; strict CORS allowlist (never `*` with credentials).
* Per-IP and per-user rate limiting on auth, server submission, votes, and comments.
* Zero-PII structured JSON logging; raw tokens, cookies, `code`, `state`, `nonce`, and `refresh_token` are never logged. Caller-supplied values (avatar parts, display names) are never echoed into error messages.
* Avatar SVGs are rendered exclusively from catalog constants and served with a strict `default-src 'none'` CSP.
* Errors returned in RFC 9457 (`application/problem+json`) format.