# Herrcht — Metaserver

[ English ](#-english) | [ Português ](#-português)

---

## 🇺🇸 English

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

### Contact & Support
- Open an **Issue** or **Discussion** in this repository.
- Contact the maintainer: `@cosmosurtada`

### License
This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see the [LICENSE](LICENSE) file for details.

---

## 🇧🇷 Português

### Sobre o Projeto
**Herrcht Metaserver** é o diretório oficial de servidores públicos do [**Herrcht**](https://github.com/herrcht), um jogo multiplayer open-source e autohospedado de estratégia e gerenciamento de civilizações.

- **Propósito:** Fornecer uma lista curada e versionada em Git de instâncias públicas do `herrcht-server` para que os jogadores descubram servidores comunitários diretamente no `herrcht-client`.
- **Governança (Abordagem JIT):** Como o projeto está em desenvolvimento inicial ativo, as regras de submissão, schemas de validação e padrões do diretório serão adicionados de forma incremental conforme a demanda surgir.

### Como Submeter um Servidor Público

1. Faça um fork deste repositório e copie `example/slug.json` para `servers/<id-do-seu-servidor>.json`.
2. **Regra de Nome de Arquivo e ID:** `slug` representa o identificador único do seu servidor em formato amigável para URLs (`kebab-case`, ex.: `servers/meu-servidor.json`). O campo `"id"` dentro do JSON **precisa ser exatamente igual ao nome do arquivo** sem `.json` (ex.: `"id": "meu-servidor"`).
3. Preencha os metadados do servidor:
  - `id`: Identificador único idêntico ao nome do arquivo (`^[a-z0-9-]+$`).
  - `name`: Nome público de exibição do servidor.
  - `baseUrl`: URL pública HTTPS da sua instância `herrcht-server` (sem barra no final).
  - `region`: Código da região física/de rede onde o servidor está hospedado (consulte a tabela abaixo).
  - `languages`: Lista de códigos de idiomas (BCP 47) tolerados/suportados para comunicação entre jogadores dentro da instância (ex.: `["en-US"]` ou `["en-US", "pt-BR"]`).
  - `official`: Deve ser `false` para servidores mantidos pela comunidade.
  - `description` *(opcional)*: Breve descrição padrão da instância. Quando `descriptions` contiver uma entrada em inglês (como `"en-US"`), `description` **deve ser idêntico ao valor em inglês**.
  - `descriptions` *(opcional)*: Objeto mapeando códigos de idioma BCP 47 para descrições traduzidas exibidas no `herrcht-client` conforme o idioma ativo do jogador. Suas chaves **devem coincidir exatamente com os idiomas declarados em `languages`** (ex.: `{"en-US": "Main server.", "pt-BR": "Servidor principal."}`).
  - `tags` *(opcional)*: Até 5 etiquetas em minúsculas, **sempre em inglês**, escolhidas da lista permitida abaixo. **Não** inclua `"official"` manualmente — ela é reservada e inserida automaticamente durante o build para instâncias oficiais.
4. Abra um **Pull Request** para a branch `main`. As verificações automáticas (`python3 scripts/build_registry.py validate`) validarão o JSON Schema, as regiões/tags permitidas e a consistência de i18n antes da aprovação pela mantenedora.

#### Regiões Suportadas (`region`)
| Código | Região | Status |
| :--- | :--- | :--- |
| `NA` | América do Norte | Suportada |
| `SA` | América do Sul | Suportada |
| `EU` | Europa | Suportada |
| `AS` | Ásia | Suportada |
| `OC` | Oceania | Suportada |
| `AF` | África | Suportada |
| `ME` | Oriente Médio | Suportada |
| `GLOBAL` | Global / Multi-região | Suportada |
| `CN` | China | **Não suportada** *(caso especial — rejeitado na validação)* |

#### Tags Permitidas (`tags` — apenas em inglês)
`standard`, `fast`, `hardcore`, `casual`, `pvp`, `pve`, `coop`, `roleplay`, `modded`, `community`, `seasonal`  
*(Nota: `official` é inserida automaticamente pelo script de build quando `official: true`.)*

### Artefatos Publicados
Sempre que alterações são integradas à branch `main`, o GitHub Actions valida todas as entradas e executa `python3 scripts/build_registry.py build` para publicar:
- `servers.json`: Índice mestre do diretório (`schemaVersion: 2`) contendo o `description` padrão de fallback e o mapa completo `descriptions` para localização.
- `servers.<locale>.json`: Arquivos planos pré-localizados por idioma (ex.: `servers.en.json`, `servers.en-us.json`, `servers.pt.json`, `servers.pt-br.json`).

### Contato & Suporte
- Abra uma **Issue** ou **Discussion** neste repositório.
- Entre em contato com a mantenedora: `@cosmosurtada`

### Licença
Este projeto está licenciado sob a **GNU Affero General Public License v3.0 (AGPL-3.0)** — consulte o arquivo [LICENSE](LICENSE) para mais detalhes.