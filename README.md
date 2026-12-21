# Herrcht — Metaserver

### About the Project
**Herrcht Metaserver** is the official public server directory for [**Herrcht**](https://github.com/herrcht), an open-source, self-hosted multiplayer strategy and civilization management game.

- **Purpose:** Provides a curated, Git-backed list of community-hosted `herrcht-server` instances so players can discover public servers directly in `herrcht-client`.
- **Governance (JIT Approach):** As the project is under active early development, submission rules, validation schemas, and directory standards will be introduced incrementally based on actual demand.

### How to Submit a Public Server

1. Fork this repository and copy `example/slug.json` to `servers/<your-server-id>.json`.
2. **Filename & ID rule:** `slug` represents your server's unique URL-safe identifier (`kebab-case`, e.g., `servers/my-server.json`). The `"id"` field inside the JSON **must match the filename** without `.json` (e.g., `"id": "my-server"`).
3. Fill in your server metadata:
   - `id`: Unique identifier matching the filename (`^[a-z0-9-]+$`).
   - `name`: Public display name of your server.
   - `baseUrl`: Public HTTPS URL of your `herrcht-server` instance (without trailing slash).
   - `region`: Physical/network hosting region code (see supported regions below).
   - `languages`: Array of BCP 47 language tags tolerated/supported for player communication in this instance (e.g., `["en-US"]` or `["en-US", "pt-BR"]`).
   - `official`: Must be `false` for community-hosted servers.
   - `description` *(optional)*: Default short summary of your instance. When `descriptions` includes an English key (such as `"en-US"`), `description` **must match that English value identically**.
   - `descriptions` *(optional)*: Object mapping BCP 47 language tags to localized descriptions displayed in `herrcht-client` according to the player's active language. Its keys **must match the exact set of tags declared in `languages`** (e.g., `{"en-US": "Main server.", "pt-BR": "Servidor principal."}`).
   - `tags` *(optional)*: Up to 5 lowercase tags **always in English** chosen from the allowed list below. Do **not** include `"official"` manually—it is reserved and injected automatically during the build for official instances.
4. Open a **Pull Request** targeting `main`. Automated checks (`python3 scripts/build_registry.py validate`) will verify your JSON schema, allowed tags/regions, and i18n consistency before a maintainer merges it.

#### Supported Regions (`region`)
| Code | Region | Status |
| :--- | :--- | :--- |
| `NA` | North America | Supported |
| `SA` | South America | Supported |
| `EU` | Europe | Supported |
| `AS` | Asia | Supported |
| `OC` | Oceania | Supported |
| `AF` | Africa | Supported |
| `ME` | Middle East | Supported |
| `GLOBAL` | Global / Multi-region | Supported |
| `CN` | China | **Not supported** *(special case — rejected by validation)* |

#### Allowed Tags (`tags` — English only)
`standard`, `fast`, `hardcore`, `casual`, `pvp`, `pve`, `coop`, `roleplay`, `modded`, `community`, `seasonal`  
*(Note: `official` is automatically injected by the build script when `official: true`.)*

### Published Artifacts
When changes are merged into `main`, GitHub Actions validates all entries and runs `python3 scripts/build_registry.py build` to publish:
- `servers.json`: Master directory index (`schemaVersion: 2`) containing the default `description` fallback and the full `descriptions` localization map.
- `servers.<locale>.json`: Pre-localized flat directory feeds per language (e.g., `servers.en.json`, `servers.en-us.json`, `servers.pt.json`, `servers.pt-br.json`).

### Community Standards
Please read our [Code of Conduct](CODE_OF_CONDUCT.md) before participating in this repository.

### Contact & Support
- Open an **Issue** or **Discussion** in this repository.
- Contact the maintainer: `@cosmosurtada`

### License
This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see the [LICENSE](LICENSE) file for details.