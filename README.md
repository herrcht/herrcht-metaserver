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
   - `region`: Physical/network hosting region (`NA`, `SA`, `EU`, `AS`, `OC`, or `GLOBAL`).
   - `languages`: Array of BCP 47 language tags tolerated/supported for player communication in this instance (e.g., `["en-US"]` or `["en-US", "pt-BR"]`).
   - `official`: Must be `false` for community-hosted servers.
   - `description` *(optional)*: Short summary of your instance.
   - `tags` *(optional)*: Up to 5 lowercase tags.
4. Open a **Pull Request** targeting `main`. Once validated and approved by the maintainer, your server will be published to the public directory.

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
   - `region`: Região física/de rede onde o servidor está hospedado (`NA`, `SA`, `EU`, `AS`, `OC` ou `GLOBAL`).
   - `languages`: Lista de códigos de idiomas (BCP 47) tolerados/suportados para comunicação entre jogadores dentro da instância (ex.: `["en-US"]` ou `["en-US", "pt-BR"]`).
   - `official`: Deve ser `false` para servidores mantidos pela comunidade.
   - `description` *(opcional)*: Breve descrição da instância.
   - `tags` *(opcional)*: Até 5 etiquetas em minúsculas.
4. Abra um **Pull Request** para a branch `main`. Após validação e aprovação pela mantenedora, seu servidor será publicado no diretório público.

### Contato & Suporte
- Abra uma **Issue** ou **Discussion** neste repositório.
- Entre em contato com a mantenedora: `@cosmosurtada`

### Licença
Este projeto está licenciado sob a **GNU Affero General Public License v3.0 (AGPL-3.0)** — consulte o arquivo [LICENSE](LICENSE) para mais detalhes.