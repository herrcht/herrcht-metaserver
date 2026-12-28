# Agent Instructions — `herrcht-metaserver`

Read this file, `docs/architecture.md`, and `docs/implemented.md` before making any changes.

## Project Identity
- **Repository:** `herrcht-metaserver`
- **Status:** Complete rewrite in **Go** (replacing the frozen static `0.4.x` GitHub Pages catalog).
- **License:** GNU AGPL-3.0
- **Primary Language:** All code, comments, tests, docs, commits, and PR descriptions must be in **English**.

## Architecture Rules
- Follow the modular layout under `cmd/metaserver/` and `internal/`.
- Keep `GET /servers.json` compatible with **Schema v2** (`schemaVersion: 2`, multilingual `descriptions` map, canonical `tags`).
- OIDC authentication (Google & Discord) is scoped **strictly** to the metaserver catalog — completely decoupled from individual game server accounts.
- Never commit secrets, OIDC client credentials, tokens, local SQLite databases, or `session-*.md` logs.
- User-submitted `baseUrl` values must enforce HTTPS in production and reject loopback/private IP ranges.

## Skills
Mandatory workflows live under `.opencode/skills/`:
- **`.opencode/skills/git-workflow/SKILL.md`** — Required before editing (branch from `develop`) and before finishing (verify, commit, merge/PR to `develop`, delete branch). Never touch `main`.

## Verification Commands
Once `go.mod` exists, run before finishing any task:
```bash
go vet ./...
go test -race ./...
go build ./cmd/metaserver

```

## Documentation Sync

Whenever endpoints, schemas, config vars, or implemented features change:

1. Update `docs/implemented.md` to reflect what actually exists in code.
2. Update `docs/architecture.md` if module boundaries, DB schema, or contracts change.