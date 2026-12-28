# Contributing to `herrcht-metaserver`

Thank you for contributing to **`herrcht-metaserver`**!

Before opening an issue or Pull Request, please read the organization-wide guidelines and our Code of Conduct:

- **General Contributing Guidelines:** [https://herrcht-docs.fgd-sys.site/contributing/general-guidelines.html](https://herrcht-docs.fgd-sys.site/contributing/general-guidelines.html)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **Roadmap:** [https://github.com/orgs/herrcht/projects/2](https://github.com/orgs/herrcht/projects/2)
- **Discussions:** [https://github.com/herrcht/herrcht-launcher-web/discussions](https://github.com/herrcht/herrcht-launcher-web/discussions)

---

## Repository-Specific Guidelines

### Current Status
The legacy static `servers.json` (Schema v2) directory is **frozen** for `0.4.x` compatibility. Do **not** open Pull Requests to add or modify server entries in the static catalog. All new development targets the **Go** metaserver rewrite.

### Development & Testing (Go)
- All code, comments, tests, commit messages, and PR descriptions must be in **English**.
- Keep changes modular under `cmd/` and `internal/`.
- Before opening a Pull Request targeting **`develop`**, verify locally:

```bash
go vet ./...
go test -race ./...
go build ./cmd/metaserver

```

### Security & Privacy Requirements

* Never commit secrets, OIDC client credentials, tokens, or database files.
* All user-submitted server URLs must enforce HTTPS in production (no loopback/private IP ranges).
* OIDC sessions must be scoped strictly to the metaserver catalog and decoupled from individual game server accounts.
* Apply input validation, rate limiting, and parameterized SQL queries to every endpoint.

---

## License

By contributing to this repository, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (unless otherwise stated in `LICENSE`).