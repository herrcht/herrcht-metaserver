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

## License

This project is licensed under the terms of the repository's `LICENSE` file.