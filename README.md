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

- **Built-in OIDC Authentication:** Sign in with **Google** or **Discord** (scoped strictly to the metaserver catalog — completely decoupled from game server accounts).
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

### Verify the service

The service exposes container-probe endpoints:

```bash
curl http://localhost:8080/healthz   # liveness  -> 200 {"status":"ok"}
curl http://localhost:8080/readyz    # readiness -> 200 {"status":"ready"} (database pinged)
```

`/readyz` returns `503 Service Unavailable` when the database is unreachable.

## License

This project is licensed under the terms of the repository's `LICENSE` file.