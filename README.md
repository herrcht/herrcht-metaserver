# Herrcht Metaserver (`herrcht-metaserver`)

> **Status: Frozen — Rewrite in Progress (Go)**
>
> The current static `servers.json` (Schema v2) directory in this repository is **frozen** for compatibility with the `0.4.x` release line and is no longer accepting new Pull Requests for community server listings.
>
> `herrcht-metaserver` is currently being rebuilt from the ground up as a dynamic **Go** service. Following the release of **Herrcht `v0.5.0`**, community server registration, voting, and comments will be handled through a dedicated page hosted at **[https://herrcht.fgd-sys.site/](https://herrcht.fgd-sys.site/)** alongside the web launcher.

---

## Current Availability (Legacy `0.4.x` Compatibility)

To avoid breaking existing `0.4.x` clients during the transition, the last frozen static snapshot continues to be served at:

- **Endpoint:** `https://meta.fgd-sys.site/servers.json`
- **Schema Version:** `2` (`schemaVersion: 2`)[cite: 11]
- **Role:** Read-only public directory for independent server discovery (this service holds no authority over individual game server accounts, worlds, or economies)[cite: 11].

GitHub Pages publishing for this repository has been deprecated in favor of the upcoming Go service deployment.

---

## What Is Coming in `v0.5.0+`

The Go rewrite replaces the manual Git/Pull Request workflow with a self-contained HTTP service while preserving discovery compatibility with `herrcht-client` and `herrcht-launcher-web`:

- **Built-in OIDC Authentication (implemented):** Sign in with **Google** or **Discord** (scoped strictly to the metaserver catalog — completely decoupled from game server accounts). Authentication is **stateless**: provider tokens never touch the database and live exclusively in encrypted (AES-256-GCM), signed HTTP-only cookies. See [Authentication](#authentication--web-ui-development).
- **Community Server Management:** Authenticated server operators will be able to submit, update, and remove their own server listings via a dedicated web page at `https://herrcht.fgd-sys.site/`.
- **Community Voting & Comments:** `UP` / `DOWN` voting and server comments surfaced directly inside the web launcher.
- **Schema v2 Compatibility:** Continued exposure of `/servers.json` with multilingual descriptions (`descriptions` map) and canonical tags.

---

## Development

### Prerequisites

- **Go 1.23+**
- **Docker** with the Compose plugin (for the development database)

### Launch the development database

A development-only Docker Compose stack is provided in [`docker-compose.dev.yml`](docker-compose.dev.yml). It runs **PostgreSQL 17** with a persistent named volume and a `pg_isready` healthcheck:

```bash
docker compose -f docker-compose.dev.yml up -d
```

Database credentials default to `metaserver` / `metaserver` / database `metaserver` and can be overridden through a `.env` file (or environment variables): `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`. Wait until the container reports `healthy`:

```bash
docker compose -f docker-compose.dev.yml ps
```

### Run the metaserver locally

With the database running, start the service against PostgreSQL:

```bash
DB_DRIVER=postgres \
DB_DSN=postgres://metaserver:metaserver@localhost:5432/metaserver?sslmode=disable \
go run ./cmd/metaserver
```

Alternatively, build the binary first and run it:

```bash
go build -o bin/metaserver ./cmd/metaserver
./bin/metaserver
```

Without any environment variables the service defaults to a local **SQLite** database (`data/metaserver.db`), so `go run ./cmd/metaserver` alone is enough for a quick start. All configuration variables are documented in [`.env.example`](.env.example).

On startup the binary automatically loads a `.env` file from the **current working directory** when present, so local configuration can live in a file instead of being prefixed onto every command. A missing `.env` is silently ignored, and real environment variables always take precedence over values defined in `.env`.

### Verify the service

The service exposes container-probe endpoints:

```bash
curl http://localhost:8080/healthz   # liveness  -> 200 {"status":"ok"}
curl http://localhost:8080/readyz    # readiness -> 200 {"status":"ready"} (database pinged)
```

`/readyz` returns `503 Service Unavailable` when the database is unreachable.

### Authentication & Web UI (development)

The service ships a minimal server-rendered UI (stdlib `html/template` + `embed.FS`, no build step):

- `GET /` — status page with the shared header account menu: authenticated users see a circular avatar + display name trigger (dropdown: Account settings, Preferences, Sign out) and their internal profile; anonymous visitors see a user-circle icon button (dropdown: Preferences, Sign in).
- `GET /login` — provider buttons with `return_to` propagation; unconfigured providers are shown as disabled.
- `GET /preferences` — standalone preferences page available logged out and logged in: segmented light/dark/system theme and English/Portuguese language controls. Anonymous choices persist in `localStorage`, cookies, and SSR; signed-in choices still sync to the account profile.
- `GET /account` — account editor: Profile (read-only monospace UUIDv4 with copy action and role badge, display name), Avatar (combinatorial selector with live preview, two columns on desktop with a sticky preview and circular color swatches for background, accent, and skin tone), Linked accounts (Google & Discord link/unlink), Session logout, and Danger Zone account deletion.

Avatars combine 8 backgrounds × 6 heads × 6 eyes × 6 mouths × 7 headgear × 8 accents × 8 skin tones (774,144 combinations). Configurations saved before skin tones existed remain valid and render with the default `sand` tone.

The UI is responsive (mobile → extra-large breakpoints with fractional-DPI-safe ranges), follows a high-contrast Apple/Google/Braun-inspired grid, supports **light/dark/system theming** and **English/Portuguese** localization. Preferences persist in the database for signed-in users and in `localStorage` + non-secret cookies for anonymous visitors, with a pre-paint bootstrap script preventing theme flashes. The translation registry (`internal/i18n`) is extensible: a new language is a new embedded catalog file.

The underlying API:

| Method | Path | Description |
| ------ | ---- | ----------- |
| `GET` | `/api/v1/auth/{provider}/login` | Starts the flow (`google` \| `discord`); optional `return_to` must be a relative internal path |
| `GET` | `/api/v1/auth/{provider}/link` | Authenticated; attaches a verified external identity to the current account |
| `GET` | `/api/v1/auth/{provider}/callback` | Completes login/link transactions (PKCE + state + nonce validated), issues internal credentials |
| `POST` | `/api/v1/auth/logout` | CSRF-protected; revokes the current refresh token; clears all auth cookies |
| `GET` | `/api/v1/auth/me` | Profile (`id`, `display_name`, `avatar_config`, `avatar_url`, `linked_providers`, `theme_preference`, `preferred_language`, `roles`, `permissions`); `401` when unauthenticated |
| `PATCH` | `/api/v1/account` | CSRF-protected; updates `display_name`, `avatar_config`, `theme_preference`, and/or `preferred_language` |
| `DELETE` | `/api/v1/account` | CSRF-protected; deletes the account (cascades identities & refresh tokens); `204` |
| `DELETE` | `/api/v1/account/identities/{provider}` | CSRF-protected; unlinks a provider (`409` for the last identity) |
| `GET` | `/api/v1/avatars/preview` | Renders a catalog avatar selection as `image/svg+xml` |
| `GET` | `/api/v1/avatars/{userID}` | Renders an account's stored avatar |

Global RBAC completes the auth milestone: every privileged action is an explicit permission, grouped into roles (`USER`, `MODERATOR`, `ADMIN` are built-in) and assigned globally to accounts. The `/admin/rbac` page (admin navigation only) provides role CRUD and user lookup/assignment; the API lives under `/api/v1/admin/*` behind `auth.RequirePermission` middleware, with anti-lockout rules (the built-in `ADMIN` role is strictly immutable — rename/modify/delete answer `403` — and can never be stripped from the last admin) and zero-PII audit logging. The first administrators can be bootstrapped via the `ADMIN_ALLOWLIST` configuration (`provider:subject` entries). Account identifiers are canonical lowercase UUIDv4 values.

Administrators can also be promoted or revoked from the command line against the configured database (`DB_DRIVER` / `DB_DSN`, including `.env`):

```bash
# Promote the internal account UUID shown on /account to ADMIN (adds ADMIN alongside USER)
go run ./cmd/metaserver admin 11111111-1111-4111-8111-111111111111

# Revoke ADMIN and ensure the account remains a normal USER
go run ./cmd/metaserver admin --revoke 11111111-1111-4111-8111-111111111111
```

With a built binary, the same commands are `./bin/metaserver admin <account-uuid>` and `./bin/metaserver admin --revoke <account-uuid>`. The identifier must be a canonical lowercase UUIDv4; legacy numeric identifiers, unknown accounts, and invalid UUIDs fail with a clear message and a non-zero exit code.

To enable a provider, set its OIDC client credentials and the cookie secret:

```bash
SESSION_SECRET=$(openssl rand -hex 32) \
OIDC_GOOGLE_CLIENT_ID=... OIDC_GOOGLE_CLIENT_SECRET=... \
OIDC_DISCORD_CLIENT_ID=... OIDC_DISCORD_CLIENT_SECRET=... \
go run ./cmd/metaserver
```

Security model highlights:

- **Internal accounts** — provider tokens (`id_token`/`access_token`/`refresh_token`) are discarded right after the OAuth callback; only internal credentials are issued. The session is a short-lived HS256 access JWT (`metaserver_access`, 15m) plus an opaque rotating refresh token (`metaserver_refresh`, 30d) stored as a SHA-256 hash — never in plaintext, never at the provider after login.
- **Verified accounts only** — Google `email_verified` and Discord `verified` must be true; unverified accounts are rejected before any user is created.
- **Cross-provider linking** — one internal account can link Google and Discord (one link per provider); an external identity can belong to at most one account, and the last identity can never be unlinked.
- **Transparent rotation & revocation** — expired access JWTs are refreshed via the rotating refresh token; revoked tokens fail cleanly, clear the cookies, and answer `401` (or redirect to `/login` for browser navigations). Account deletion invalidates sessions immediately.
- **CSRF protection** — state-changing endpoints validate `Origin`/`Referer` allowlists or a double-submit `X-CSRF-Token` header.
- **Generated avatars** — no uploads and no external provider avatar images: avatars are deterministic combinatorial SVGs rendered from a fixed catalog and served with a strict `default-src 'none'` CSP.

Cookie flags (`COOKIE_SECURE`, `COOKIE_SAMESITE`) are configurable; see [`.env.example`](.env.example).

## License

This project is licensed under the terms of the repository's `LICENSE` file.