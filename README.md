<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" width="100%" alt="Vulfixx — Track vulnerabilities and route relevant alerts">
</picture>

**Track advisories for your assets and route the alerts you need.**

<a href="#quick-start">Quick start</a> · <a href="guide/README.md">Reference</a> · <a href="https://github.com/arumes31/vulfixx/issues">Support</a>

</div>

[![CI][badge-ci]][ci-link] [![GHCR][badge-pkg]][pkg-link] [![GitHub stars][badge-stars]][stars-link] [![Issues][badge-issues]][issues-link] [![MIT license][badge-license]][license-link]

<details>
<summary>Contents</summary>

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Contributing and support](#contributing-and-support)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img src=".github/assets/features-light.svg" width="100%" alt="Vulfixx feature overview: CVE sources, Asset matching, Alert filters, Email digests, Webhooks and RSS, Analyst workspace">
</picture>

- Collect vulnerability advisories and enrich them with severity, exploit likelihood and affected-product signals.
- Match records to your assets and define which findings should send a notification.
- Review advisories in the analyst UI, or route approved matches to email, RSS or webhooks.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img src=".github/assets/how-it-works-light.svg" width="100%" alt="Vulfixx illustrated workflow: Sync advisories, Match your assets, Route matching alerts">
</picture>

Workers ingest and normalize advisories. Vulfixx matches them to configured assets and applies alert filters. Analysts see the results in the UI and get notifications through configured channels.

## Quick start

On a host with Git, Docker and Compose v2:

```sh
git clone https://github.com/arumes31/vulfixx.git && cd vulfixx
cp .env.example .env
```

Replace the placeholder values for database and startup account credentials, random keys, and required SMTP settings as documented in [configuration](guide/README.md#ref-configuration). Then, **on linux/amd64**, use the published stack:

```sh
docker compose -f docker-compose.ghcr.yml up -d
```

Open through an HTTPS proxy with restricted `TRUSTED_PROXIES`. The current Compose files do not forward `SECURE_COOKIE` from `.env`; use HTTPS rather than assuming an env-file edit makes Docker login work over plain HTTP.

## Installation

<details open>
<summary>Docker (GHCR)</summary>

The [published Compose stack](docker-compose.ghcr.yml) includes Vulfixx, PostgreSQL, Redis and an optional-enrichment Ollama service. At verification time the published `:latest` index advertised **linux/amd64**. No arm64 support is implied by a container tag.

| Reference | Use |
| --- | --- |
| `ghcr.io/arumes31/vulfixx:latest` | Rolling image used by the Compose file. |
| `ghcr.io/arumes31/vulfixx@sha256:3f10e4fd65bd4c53783105c46b2213984cb9b781a52f7836ba4b413dddf85aeb` | Verified immutable application-image digest. |

Use the bundled Compose file for database, queue and worker setup instead of starting the application as a standalone container without its dependencies.

</details>

<details>
<summary>Local container build</summary>

[The source-build Compose file](docker-compose.yml) builds the app from the checkout. After preparing the same `.env`, use `docker compose up -d --build` with a supported local toolchain. View [the full setup instructions](guide/README.md#ref-getting-started).

</details>

### Upgrade and rollback

1. Confirm which app, PostgreSQL and Redis versions are running. Take a verified PostgreSQL backup and preserve deployment settings and image digests.
2. Review migration requirements before pulling and restarting. The current checked-in PostgreSQL image can upgrade an older data directory when the service starts; do not treat initial startup as a routine app-only restart.
3. For an app-only update, use the same Compose file and select the intended app image. A prior container image does **not** undo a database major upgrade. If rollback is needed after a major migration, restore the verified pre-upgrade backup into a compatible database rather than pointing an older PostgreSQL image at the upgraded volume.

## Configuration

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `DB_PASSWORD` | Placeholder in example | Yes | PostgreSQL password. |
| `ENCRYPTION_KEY`, `SESSION_KEY`, `CSRF_KEY` | Placeholder | Yes | Replace each with an independent random value. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `ADMIN_TOTP_SECRET` | Placeholders | Initial setup | Seed an administrator; TOTP is mandatory. |
| `SMTP_PASS` | Placeholder | Checked-in Compose | Compose requires a value even if you are staging SMTP configuration. |
| `TRUSTED_PROXIES` | Unset in example | Proxy setups | Trust only your actual reverse proxy addresses. |
| `LLM_PROVIDER` | Defined in configuration | No | Optional advisory enrichment; review what can leave your network. |

See [.env.example](.env.example) and the [complete configuration table](guide/README.md#ref-configuration).


### Troubleshooting

- If startup reports a missing variable, use `docker compose -f docker-compose.ghcr.yml config --quiet`; do not share rendered environment values.
- If you cannot complete the admin login, confirm the authenticator's TOTP secret and clock before assuming SMTP or Redis has failed.
- Check PostgreSQL and Redis health before changing application credentials.
- Keep backups out of the web root and verify them separately from HTTP health checks.
- Behind HTTPS, keep secure cookies enabled and verify proxy forwarding settings.

## Documentation

- [Alert selection, analyst workspace and architecture](guide/README.md#ref-key-features)
- [Security and deployment notes](guide/README.md#ref-security)
- [Development and test commands](guide/README.md#ref-development-workflow)

## Contributing and support

Open an [issue](https://github.com/arumes31/vulfixx/issues) with the app version, platform, and reproducible steps. Remove credentials, tokens, private hosts, and personal data from logs. Report vulnerabilities through [SECURITY.md](SECURITY.md), not a public issue.

For implementation changes, use the test and development instructions in the [reference](guide/README.md).

## Star history

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/vulfixx&amp;type=Date&amp;theme=dark">
  <img src="https://api.star-history.com/svg?repos=arumes31/vulfixx&amp;type=Date" alt="Star history for Vulfixx">
</picture>

## License

[MIT](LICENSE).

[badge-ci]: https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/docker-build.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions
[ci-link]: https://github.com/arumes31/vulfixx/actions/workflows/docker-build.yml
[badge-pkg]: https://img.shields.io/badge/GHCR-vulfixx-2486ed?style=flat-square&labelColor=black&logo=docker
[pkg-link]: https://github.com/arumes31/vulfixx/pkgs/container/vulfixx
[badge-stars]: https://img.shields.io/github/stars/arumes31/vulfixx?style=flat-square&labelColor=black&logo=github
[stars-link]: https://github.com/arumes31/vulfixx/stargazers
[badge-issues]: https://img.shields.io/github/issues/arumes31/vulfixx?style=flat-square&labelColor=black&logo=github
[issues-link]: https://github.com/arumes31/vulfixx/issues
[badge-license]: https://img.shields.io/github/license/arumes31/vulfixx?style=flat-square&labelColor=black
[license-link]: LICENSE
