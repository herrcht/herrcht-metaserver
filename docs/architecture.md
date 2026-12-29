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
* `GET /api/v1/auth/me` (`id`, `display_name`, `avatar_config`, `avatar_url`, `linked_providers`, `theme_preference`, `preferred_language`, `roles`, `permissions`)
* **Account management:**
* `PATCH /api/v1/account` (CSRF-protected; updates `display_name`, `avatar_config`, `theme_preference`, and/or `preferred_language`)
* `DELETE /api/v1/account` (CSRF-protected; deletes the account, cascades identities and refresh tokens, clears cookies, `204`)
* `DELETE /api/v1/account/identities/{provider}` (CSRF-protected; refuses to unlink the last identity with `409`)
* **Avatars:**
* `GET /api/v1/avatars/preview` (query params; renders a catalog configuration as `image/svg+xml`)
* `GET /api/v1/avatars/{userID}` (renders the account's stored avatar)
* **Admin RBAC (permission-gated; mutations CSRF-protected):**
* `GET /api/v1/admin/permissions` (`ROLE_VIEW`; the permission catalog)
* `GET /api/v1/admin/roles` / `GET /api/v1/admin/roles/{id}` (`ROLE_VIEW`; roles with permissions and user counts)
* `POST /api/v1/admin/roles` (`ROLE_CREATE`; code, name, description, priority, permissions[])
* `PATCH /api/v1/admin/roles/{id}` (`ROLE_UPDATE`; name, description, priority, replacement permissions[]; code immutable; `403` for the immutable `ADMIN` role)
* `DELETE /api/v1/admin/roles/{id}` (`ROLE_DELETE`; `403` for the immutable `ADMIN` role, `409` for other system or still-assigned roles)
* `GET /api/v1/admin/users?query=&page=&size=` (`USER_SEARCH`; case-insensitive paginated search by display name or exact canonical UUIDv4)
* `GET /api/v1/admin/users/{id}` (`USER_VIEW`; minimal profile + roles + effective permissions; `{id}` is a UUIDv4)
* `PUT /api/v1/admin/users/{id}/roles` (`USER_ASSIGN_ROLE`; replace global role assignments; `409` when it would demote the last admin)

### Authentication (Internal Accounts + JWT)

* **Internal accounts:** OIDC providers are used strictly during the OAuth callback to prove an external identity (`email_verified == true` for Google, `verified == true` for Discord; the Discord `identify email` scope is kept because Discord only populates `verified` when `email` is granted — the address itself is never stored, returned, or logged). Provider tokens (`id_token`/`access_token`/`refresh_token`) are discarded immediately after the profile is extracted: they never touch the database or the cookies.
* **Cross-provider identity linking:** `user_identities` links any number of providers (at most one per provider) to one internal account. `UNIQUE(provider, provider_user_id)` guarantees an external identity belongs to at most one account; `UNIQUE(user_id, provider)` guarantees one link per provider. Unlinked logins register a new account (random combinatorial avatar, provider display name sanitized against the account charset); authenticated `/link` flows reject `identity_already_linked` / `provider_already_linked` without modifying anything, and unlinking the last identity is refused (`409`) so accounts can never be orphaned.
* **Internal session credentials (HTTP-only cookies, configurable `Secure`/`SameSite`):**
  * `metaserver_access` — short-lived (15m) HS256 JWT signed with a key HKDF-derived (purpose-separated) from `SESSION_SECRET`; minimal claims (`sub` = internal user UUIDv4, `iat`, `exp`, `iss`).
  * `metaserver_refresh` — opaque 32-byte base64url token (30d TTL); only its SHA-256 hash is stored in `refresh_tokens`.
* **Transparent rotation:** when the access JWT is expired/missing/invalid and a valid, unrevoked refresh token is present, the refresh row is revoked, a fresh pair is issued, and the request continues. Revoked/expired/unknown refresh tokens clear all auth cookies and answer `401` (or `302` to `/login` for HTML navigations). Logout revokes the current refresh token immediately; account deletion is enforced immediately on every authenticated request (the middleware verifies the account still exists, even while an access JWT is technically unexpired).
* **CSRF:** state-changing endpoints validate `Origin`/`Referer` against an allowlist (CORS origins + `PUBLIC_BASE_URL` origin + same-host) or fall back to a double-submit `X-CSRF-Token` header mirrored from the non-HttpOnly `metaserver_csrf` cookie.
* **Web UI:** a minimal server-rendered UI (`/`, `/login`, `/account`, `/preferences`, `/admin/rbac`; `html/template` + `embed.FS`) exercises the flow in the browser. The shared header keeps the brand on the left and pushes the user menu to the far right (`.header-top` flex `space-between`, `.site-nav` `margin-left: auto`): authenticated users see a pill trigger with the circular avatar + display name + chevron (no literal `Account` label) whose dropdown carries `Account settings`, `Preferences`, a separator, `Admin` (`/admin/rbac`, gated by admin access), a separator, and `Log out`; anonymous visitors see a compact circular user-circle icon trigger (`user-menu-trigger-guest`) with `Preferences` and `Sign in`. The dropdown (`role="menu"`, `role="menuitem"`, `role="separator"`, `hidden`) toggles on click/tap everywhere via `initUserMenu()` in `app.js` (`is-open` + `aria-expanded`), closes on outside click or Escape with focus returning to the trigger, and opens on hover on precise pointer devices through the stylesheet (`@media (hover: hover) and (pointer: fine)`), positioned `top: calc(100% + 8px); right: 0`. Buttons share one `.button` base (36px min-height, 8/16px padding, 8px radius, consistent typography + transitions) with `.primary`, `.secondary`, `.ghost`, `.danger`, and `.compact` variants; `:disabled`/`[aria-disabled="true"]` render with reduced opacity and `cursor: not-allowed`. `/account` contains Profile (read-only monospace UUIDv4 + copy action and localized role badge), Avatar (two-column editor with sticky preview + circular color swatches + segmented shape control), Linked accounts, Session, and Danger Zone. `/preferences` is a standalone page reachable both logged out and logged in with theme/language segmented controls. It never renders tokens.

### UI Preferences, Theming & i18n

* **Preferences (migration `004_user_preferences`):** `users.theme_preference` (`'light' | 'dark' | 'system'`, NOT NULL DEFAULT `'system'`, CHECK-enforced — the mode set is fixed) and `users.preferred_language` (NOT NULL DEFAULT `'en'`; deliberately **not** CHECK-constrained because the language registry is extensible — new languages need no migration). Column defaults backfill every existing row.
* **Resolution order (server-side rendering):** authenticated database preference → `?lang=` query parameter (validated, persisted to the preference cookie) → preference cookies (`metaserver_lang`, `metaserver_theme`; non-HttpOnly, non-secret) → `Accept-Language` (q-values and region fallback) → defaults (`en`, `system`). Invalid values are ignored at every step.
* **Sync strategy:** unauthenticated users change theme/language on `/preferences` (linked from the header icon menu on home/login) and keep them in `localStorage` plus the preference cookies (the cookies make SSR render the right HTML with no flash); an anonymous pre-paint `<script>` applies the stored theme before first paint. Authenticated pages render database preferences authoritatively (no localStorage override) and sync them back to `localStorage` on load; changing a preference on `/preferences` updates `localStorage`/cookies immediately and persists via `PATCH /api/v1/account`, so logged-in users can still sync preferences to their profile.
* **Theming:** semantic CSS custom properties (`--bg`, `--surface`, `--text`, `--muted`, `--border`, `--primary`, `--error`, `--success`) defined for light and dark palettes; `data-theme="light"|"dark"` on `<html>` selects explicitly, `system` (or no attribute) follows `prefers-color-scheme`.
* **i18n (`internal/i18n`):** an extensible registry of embedded JSON message catalogs (`en`, `pt`). Adding a language = adding one catalog file. Resolution validates every candidate against the registry; missing keys fall back to the default catalog and finally to the key itself. All server-rendered strings (navigation, forms, provider linking, error messages like `unverified_account` / `identity_already_linked` / `provider_already_linked`, theme/language labels) are translated; `<html lang>` reflects the active locale. API problem+json responses remain English (machine contract).
* **Responsive stylesheet (`internal/web/static/style.css`):** all base/shared styles live outside media queries; each `@media` block contains only its range's overrides. Fractional upper bounds (`.98px`) prevent overlap on fractional-DPI/zoomed viewports. Breakpoints: mobile `max-width: 575.98px`, small-tablet gap fill `576px–767.98px`, tablet `768px–991.98px`, desktop `992px–1199.98px`, extra large `min-width: 1200px`. Shared behavior lives in `internal/web/static/app.js` (vanilla JS, zero build step).

### Combinatorial SVG Avatars (`internal/avatar`)

* No file uploads and no external provider avatar URLs: an avatar is a JSON selection of one part per category (background, head, eyes, mouth, headgear, accent, skin tone) from a fixed server-side catalog (8×6×6×6×7×8×8 = 774,144 combinations). Skin tone is persisted inside the existing `avatar_config` JSON; legacy configs omitting `skin` default to `sand` on read, so no schema migration is required. The catalog also carries fixed palette colors for background/accent/skin parts so clients render circular swatches without duplicating constants.
* Configurations are strictly validated on write (unknown keys/values rejected, client input never echoed in errors); rendering emits only catalog constants, so injection is structurally impossible. Legacy configs without `skin` render with the default tone; explicit empty/unknown skin values are rejected.
* `GET /api/v1/avatars/preview` (query params; `skin` optional for legacy URLs) and `GET /api/v1/avatars/{userID}` serve `image/svg+xml` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` and safe caching headers. The single per-account endpoint drives every avatar surface (header, profile, editor) for visual consistency.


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

### RBAC (Global, Permission-Based)

* Every privileged action is an explicit `Permission` (`ROLE_VIEW`, `ROLE_CREATE`, `ROLE_UPDATE`, `ROLE_DELETE`, `USER_VIEW`, `USER_SEARCH`, `USER_ASSIGN_ROLE`, `SERVER_CREATE`, `SERVER_UPDATE_ANY`, `SERVER_DELETE_ANY`, `SERVER_SET_OFFICIAL`, `COMMENT_DELETE_ANY`), seeded by migration `005_rbac`.
* **Roles** group permissions. Built-in system roles: `USER` (default for new accounts — seeded with `SERVER_CREATE`), `MODERATOR` (content moderation + `USER_VIEW`/`USER_SEARCH`), `ADMIN` (every permission). Role codes are uppercase slugs and immutable after creation. Other system roles cannot be deleted (`409`); the built-in `ADMIN` role is strictly immutable — it cannot be renamed, modified, or deleted (`403` with an explicit problem response).
* **Global assignments** live in `user_roles` (composite PK, `assigned_by` audit column kept on user deletion). New accounts are backfilled to `USER`; registration assigns the default role in the same transaction path as the identity insert.
* **Enforcement:** `auth.Middleware.RequirePermission(code)` wraps every admin route (after `RequireUser`): `401` unauthenticated, RFC 9457 `403` without the permission. Effective permissions are the union of the assigned roles' grants, read fresh from the database on every check, so revocations take effect on the next request.
* **Anti-lockout & safety:** the `ADMIN` role is immutable at both the storage and auth-service layers (`403` on rename/modify/delete), other system roles and still-assigned roles cannot be deleted (`409`), and the `ADMIN` role cannot be removed from the last remaining admin user (`409`). All role CRUD and assignment changes are audit-logged via `log/slog` with zero-PII fields (action, actor user UUID, target role/user UUID).
* **Bootstrap:** `ADMIN_ALLOWLIST` (configuration, never code) seeds the first administrators at startup; entries are `provider:subject` or bare subjects matched against any provider. Unregistered identities are skipped — an existing admin grants `ADMIN` later from the UI. Operators can also promote/revoke a registered account from the command line: `metaserver admin <account-uuid>` grants `ADMIN`; `metaserver admin --revoke <account-uuid>` removes `ADMIN` and ensures the baseline `USER` role. The account UUID is the canonical lowercase UUIDv4 shown on `/account`; invalid or legacy numeric identifiers fail with a clear error.
* **Admin UI:** `/admin/rbac` (reachable from the header user menu only with `ROLE_VIEW`/`USER_VIEW`/`USER_SEARCH`; localized `403` otherwise) with role CRUD (permission checkboxes) and user lookup/assignment sections. The `ADMIN` role renders a subtle `System · Immutable` / `Sistema · Imutável` badge and its Edit action is rendered **disabled** in `admin.js` (`disabled`, `aria-disabled="true"`, localized tooltip "The ADMIN role cannot be edited." / "A função ADMIN não pode ser editada.", plus a defensive guard in `openRoleForm` so the form never opens for it); the API rejects mutations as well (`403 ADMIN Role Immutable`). Fully localized (`en`/`pt`), themed, and responsive per the shared stylesheet rules.

## Database Tables

* `users` (id — canonical lowercase UUIDv4 TEXT/UUID primary key, display_name — validated length/charset, avatar_config — JSON catalog selection, theme_preference — CHECK light/dark/system, preferred_language — validated against the i18n registry, created_at, updated_at) — internal account only: no provider columns, no emails, no provider tokens, no admin flags.
* `user_identities` (id, user_id → users ON DELETE CASCADE, provider ∈ {google, discord}, provider_user_id, created_at — unique `(provider, provider_user_id)`, unique `(user_id, provider)`).
* `refresh_tokens` (id, user_id → users ON DELETE CASCADE, token_hash — UNIQUE SHA-256 hex of the opaque refresh token, never plaintext, expires_at, revoked_at nullable, created_at).
* `permissions` (code PK — uppercase snake_case, description NOT NULL, created_at).
* `roles` (id, code UNIQUE — uppercase slug, name NOT NULL, description nullable, is_system NOT NULL DEFAULT false, priority NOT NULL DEFAULT 0, created_at, updated_at).
* `role_permissions` (role_id → roles ON DELETE CASCADE, permission_code → permissions ON DELETE CASCADE — composite PK).
* `user_roles` (user_id → users ON DELETE CASCADE, role_id → roles ON DELETE RESTRICT, assigned_by → users ON DELETE SET NULL nullable, assigned_at — composite PK).
* `servers` (id, owner_id, name, base_url, region, languages_json, descriptions_json, tags_json, official, created_at, updated_at)
* `server_votes` (server_id, user_id, value, updated_at — unique `(server_id, user_id)`)
* `server_comments` (id, server_id, user_id, body, deleted_at, created_at)

> Migration history: `001_init` created the original profile-based schema; `002_stateless_auth` dropped `sessions` and trimmed `users` to the stateless-auth minimal profile; `003_accounts_and_identities` rebuilt `users` into pure internal accounts, added `user_identities` and `refresh_tokens`, and backfilled legacy rows (one identity each, default avatar configuration, empty display names normalized to `Explorer`); `004_user_preferences` added the `theme_preference` and `preferred_language` columns (defaults backfill every existing row); `005_rbac` added the permission catalog, roles, grants, and global assignments with idempotent seeds (system roles, grants, `USER` backfill for role-less accounts); `006_uuid_users` rebuilt `users` and every table that references it (`user_identities`, `refresh_tokens`, `user_roles`, `servers`, `server_votes`, `server_comments`) to remap existing numeric IDs to freshly generated UUIDv4 values while preserving all rows, preferences, timestamps, foreign keys, and cascades.

## Security Baseline

* Authorization Code Flow with PKCE (`S256`), `state`, and `nonce`; Google id_tokens verified locally (JWKS signature, `iss`, `aud`, `exp`, `nonce`); provider tokens discarded after the callback.
* Internal HTTP-only cookies (`metaserver_access` HS256 JWT + opaque `metaserver_refresh`, SHA-256-hashed at rest) with configurable `Secure` and `SameSite` + CSRF protection (origin/referer allowlist or double-submit token) for state-changing endpoints.
* Parameterized SQL queries only; strict CORS allowlist (never `*` with credentials).
* Per-IP and per-user rate limiting on auth, server submission, votes, and comments.
* Zero-PII structured JSON logging; raw tokens, cookies, `code`, `state`, `nonce`, and `refresh_token` are never logged. Caller-supplied values (avatar parts, display names) are never echoed into error messages.
* Avatar SVGs are rendered exclusively from catalog constants and served with a strict `default-src 'none'` CSP.
* Errors returned in RFC 9457 (`application/problem+json`) format.