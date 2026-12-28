# Implemented Features — `herrcht-metaserver`

Last updated: 2026-12-27

## Repository & Governance Baseline
- Legacy static `servers.json` (Schema v2) frozen for `0.4.x` compatibility and served externally at `https://meta.fgd-sys.site/servers.json`.
- `README.md` updated to announce the Go rewrite and future community registration page at `https://herrcht.fgd-sys.site/`.
- Project standards added: `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md`.
- Security tooling configured: Dependabot alerts, Dependabot security updates, Private Vulnerability Reporting, and CodeQL workflow for Go.
- Agent documentation initialized: `AGENTS.md`, `docs/architecture.md`, `docs/implemented.md`, and `.opencode/skills/git-workflow/SKILL.md`.

## Go Service (Rewrite in Progress)
- [ ] Subissue 1: Go project scaffold, config, DB schema & migrations, `/healthz`, `/readyz`
- [ ] Subissue 2: Google & Discord OIDC authentication and session management
- [ ] Subissue 3: Schema v2 directory endpoints and community server CRUD
- [ ] Subissue 4: `UP` / `DOWN` voting API
- [ ] Subissue 5: Server comments API and moderation controls
- [ ] Subissue 6: Rate limiting, structured logging, and OpenAPI 3 spec
- [ ] Subissue 7: Dockerfile, CI/CD workflow, and `herrcht-launcher-web` integration