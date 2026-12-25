<div align="center">

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" width="100%" alt="Vulfixx: self-hosted CVE tracking and alerts">
</picture></p>

**Get only the CVE alerts that match your assets and rules.**

[Quick start](#quick-start) · [Installation](#installation) · [Configuration](#configuration) · [Guide](guide/README.md) · [Changelog](CHANGELOG.md) · [Issues](https://github.com/arumes31/vulfixx/issues)

[![Go version][badge-go]][go-link] [![CI][badge-ci]][ci-link] [![License][badge-license]][license-link] [![GHCR][badge-pkg]][pkg-link] [![GitHub stars][badge-stars]][stars-link]

</div>

<details>
<summary>Contents</summary>

[Features](#features) · [How it works](#how-it-works) · [Quick start](#quick-start) · [Installation](#installation) · [Configuration](#configuration) · [Documentation](#documentation) · [Contributing](#contributing) · [Community and support](#community-and-support) · [Star history](#star-history) · [License](#license)

</details>

## Features

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img src=".github/assets/features-light.svg" width="100%" alt="Feature overview: threat intel sync, asset matching, alert filters, email digests, webhooks and RSS, analyst views">
</picture></p>

<table>
<tr><td width="50%"><b>Threat intelligence</b><br>NVD, CISA KEV, EPSS, OSV, GreyNoise, vendor advisories and public exploit counts.</td>
<td width="50%"><b>Asset matching</b><br>Keywords link CVEs to the systems you run, with priorities P0 to P3.</td></tr>
<tr><td><b>Delivery</b><br>Instant alerts or digests by email, Slack, Teams and signed webhook. Personal RSS feeds.</td>
<td><b>Analyst workspace</b><br>Sort, filter, annotate and export. Teams, live activity and an audit log.</td></tr>
<tr><td><b>Hardened by default</b><br>Two-factor admin login, encrypted secrets, a non-root image with a read-only filesystem.</td>
<td><b>Optional LLM</b><br>Ollama, Gemini, Mistral or an OpenAI-compatible API fills in missing vendor names.</td></tr>
</table>

You decide what is worth an alert with a one-line rule per monitor:

```text
severity > 8 && epss > 0.1
cisa = true || buzz > 5
```

## How it works

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img src=".github/assets/how-it-works-light.svg" width="100%" alt="Workflow: sync NVD and vendor data, enrich with KEV, EPSS and OSV, match assets and filters, alert by email or webhook">
</picture></p>

Background workers sync new CVEs and enrich them. Each CVE is matched against your keywords and assets, then checked against your filter rule. Matches go out at once or in a digest, and every CVE stays searchable in the dashboard.

## Quick start

You need Git, OpenSSL and Docker with Compose v2. On Windows, use Git Bash or WSL.

```sh
git clone https://github.com/arumes31/vulfixx.git && cd vulfixx
```

Create `.env` with fresh random keys. An existing file stays untouched:

```sh
test -e .env || cat > .env <<EOF
DB_PASSWORD=$(openssl rand -hex 32)
REDIS_PASSWORD=$(openssl rand -hex 32)
ENCRYPTION_KEY=$(openssl rand -hex 32)
SESSION_KEY=$(openssl rand -hex 32)
CSRF_KEY=$(openssl rand -hex 32)
WEBHOOK_SECRET=$(openssl rand -hex 32)
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=$(openssl rand -hex 16)
ADMIN_TOTP_SECRET=$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 32)
SMTP_PASS=not-configured
LLM_PROVIDER=none
EOF
```

Start the app with PostgreSQL and Redis:

```sh
docker compose -f docker-compose.ghcr.yml up -d app
```

Then sign in at <http://localhost:8080>:

1. Run `grep ADMIN_ .env` to see your login.
2. Add `ADMIN_TOTP_SECRET` to an authenticator app as a time-based key. You need its code after the password.
3. Create a monitor under Subscriptions. The first NVD sync fills the dashboard in the background.

Keep a copy of `.env`: without `ENCRYPTION_KEY`, the stored TOTP secrets, webhook URLs, feed tokens and invite codes are lost. Keep it apart from the database backups, because both together reveal these secrets. To send mail, set the `SMTP_*` variables and run the last command again.

## Installation

<details open>
<summary><b>Docker (GHCR)</b></summary>

[docker-compose.ghcr.yml](docker-compose.ghcr.yml) is the full stack. An excerpt with the parts you may want to change:

```yaml
services:
  app:
    image: ghcr.io/arumes31/vulfixx:latest
    ports:
      # loopback only: add a TLS proxy
      - "127.0.0.1:8080:8080"
  db:     # PostgreSQL 18, volume "pgdata"
  redis:  # sessions and queue: ./data/redis
  ollama: # local LLM: ./data/ollama
```

The quick start runs it without Ollama. To add the local LLM, remove `LLM_PROVIDER=none` from `.env` and run `docker compose -f docker-compose.ghcr.yml up -d`.

**With your own PostgreSQL and Redis**, reuse the `.env` from the quick start. Set `DB_PASSWORD` to the password of your database user and `REDIS_PASSWORD` to the one of your Redis (remove the line if it has none), and run only the app:

```sh
docker run -d --name vulfixx --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 --env-file .env \
  -e DB_HOST=postgres.internal -e DB_PORT=5432 -e DB_USER=cveuser -e DB_NAME=cvetracker \
  -e REDIS_URL=redis.internal:6379 ghcr.io/arumes31/vulfixx:latest
```

If PostgreSQL runs on another machine, add `-e DB_SSLMODE=verify-full`, or `require` when its certificate cannot be checked. The default `prefer` falls back to an unencrypted connection. The database user must be allowed to create the `pg_trgm` extension. Do not pass a copy of `.env.example`: `--env-file` keeps its comments as part of the values.

| Tag | Content |
| --- | --- |
| `latest`, `edge` | The current `main` branch. The Compose file uses `latest`. |
| `X.Y.Z`, `X.Y` | A release. These tags start with the first release. |
| `sha-<short>` | One commit. Set `VULFIXX_TAG=sha-<short>` in `.env` to pin a version or to roll back. |

Images are built for `linux/amd64` and `linux/arm64`. `docker buildx imagetools inspect ghcr.io/arumes31/vulfixx:latest` shows the current digest if you want to pin it.

**Update:** back up first, then pull and restart. Without Ollama, add `app` to the `pull` and to the `up -d`.

```sh
docker compose -f docker-compose.ghcr.yml exec -T db \
  pg_dump -U cveuser -Z 6 cvetracker > vulfixx-backup.tmp \
  && mv vulfixx-backup.tmp vulfixx-backup.sql.gz \
  && docker compose -f docker-compose.ghcr.yml pull \
  && docker compose -f docker-compose.ghcr.yml up -d
```

The backup does not contain `.env`. A restore needs the same `ENCRYPTION_KEY`. After a rollback to an image from before 26 December 2026, feed URLs, invite codes and open email links do not work until you update again.

<details>
<summary>Before a PostgreSQL major upgrade or a rollback</summary>

- The Compose file pins PostgreSQL. After `git pull` it can name a new major version, and the `db` container then upgrades the `pgdata` volume in place at its next start. Treat that as a migration, not as a restart.
- Write down the running versions and check that the backup restores. An older app image does not undo a database upgrade. To go back, restore the backup into a matching PostgreSQL version. Never start an older PostgreSQL on the upgraded volume.

</details>

<details>
<summary>Troubleshooting</summary>

- **`denied` on pull:** the image is public, so an expired login is the usual cause. Run `docker logout ghcr.io` and pull again.
- **Apple Silicon:** the arm64 image runs natively. `no matching manifest` means an old tag: pull `latest`, or add `--platform linux/amd64`.
- **`permission denied` in `./data`:** the app runs as UID and GID 10001 and needs no volume. `./data/redis` belongs to the Redis user: `sudo chown -R 999:1000 data/redis`. A file you mount into the app must be readable for UID 10001.
- **The app keeps restarting:** `docker logs -f vulfixx-app-1` names the missing variable or the placeholder that is still set.
- **The login page comes back after the password:** the browser dropped the `Secure` cookie on plain HTTP. Use HTTPS, or set `SECURE_COOKIE=false` for a local test.
- **The TOTP code is rejected:** compare the clocks of the server and the phone.
- **`LLM TEST FAILED` in the log:** expected with `LLM_PROVIDER=none`.

</details>

</details>

<details>
<summary><b>Docker, built from source</b></summary>

[docker-compose.yml](docker-compose.yml) builds the images from your checkout and uses the same `.env`:

```sh
docker compose up -d --build app
```

</details>

<details>
<summary><b>Go toolchain</b></summary>

You need the Go version from [go.mod](go.mod), PostgreSQL and Redis. Start the binary in the repository root, because it reads `templates/` and `static/` from there:

```sh
go build -o cve-tracker ./cmd/cve-tracker
set -a && . ./.env && set +a
DB_HOST=localhost DB_PORT=5432 DB_USER=cveuser DB_NAME=cvetracker REDIS_URL=localhost:6379 ./cve-tracker
```

</details>

## Configuration

Compose reads these variables from `.env`. The quick start already sets every required one. The defaults are those of the GHCR Compose file.

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `DB_PASSWORD` | none | Yes | PostgreSQL password. |
| `ENCRYPTION_KEY` | none | Yes | Encrypts TOTP secrets, webhook URLs, feed tokens and team invite codes. Any random string. Do not change it later. |
| `SESSION_KEY`, `CSRF_KEY` | none | Yes | 32 bytes each: 64 hex characters, base64 of 32 bytes, or 32 plain characters. |
| `REDIS_PASSWORD` | none | No | Password of the bundled Redis. The quick start sets it. |
| `WEBHOOK_SECRET` | none | Yes | The signing key of each user for outgoing webhooks is derived from it. |
| `ADMIN_EMAIL` | none | Yes | Login of the first administrator. |
| `ADMIN_PASSWORD`, `ADMIN_TOTP_SECRET` | none | Yes | Used when that account is created. The TOTP secret is base32. |
| `SMTP_PASS` | none | Yes | SMTP password. Must not be empty, even without mail. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_MAILFROM` | example values | For mail | Your mail server and the sender address. |
| `BASE_URL` | `http://localhost:8080` | In production | Public address, used for links in mails and feeds. |
| `TRUSTED_PROXIES` | loopback only | Behind a proxy | Comma-separated IP addresses or CIDR ranges of your proxy. Never include clients: they could fake their address. |
| `SECURE_COOKIE` | `true` | No | Set `false` only for a local test over plain HTTP. |
| `NVD_API_KEY` | none | No | Raises the NVD limit from 5 to 50 requests per 30 seconds. |
| `LLM_PROVIDER` | `ollama` | No | Provider chain such as `gemini,mistral`. `none` turns it off. Cloud providers receive the CVE text. |

The app refuses to start with most placeholders from [.env.example](.env.example); it does not detect the example `CSRF_KEY` and `SMTP_PASS`. The guide lists [every variable](guide/README.md#ref-configuration).

## Documentation

- [Features in detail](guide/README.md#ref-key-features) and [LLM extraction](guide/README.md#ref-optional-llm-extraction)
- [Architecture](guide/README.md#ref-project-architecture), [project structure](guide/README.md#ref-project-structure), [security model and known limits](guide/README.md#ref-security)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the setup and the checks, and follow the [Code of Conduct](CODE_OF_CONDUCT.md). Look for a [good first issue](https://github.com/arumes31/vulfixx/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22), or open an issue before a larger change.

<a href="https://github.com/arumes31/vulfixx/graphs/contributors"><img src="https://contrib.rocks/image?repo=arumes31/vulfixx" alt="Vulfixx contributors"></a>

## Community and support

- Bugs and ideas: [open an issue](https://github.com/arumes31/vulfixx/issues/new/choose). Remove keys, tokens and private host names from logs first.
- Vulnerabilities: report them privately as described in [SECURITY.md](SECURITY.md).

## Star history

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/vulfixx&amp;type=Date&amp;theme=dark">
  <img src="https://api.star-history.com/svg?repos=arumes31/vulfixx&amp;type=Date" alt="Star history of Vulfixx">
</picture></p>

## License

[MIT](LICENSE)

[badge-go]: https://img.shields.io/github/go-mod/go-version/arumes31/vulfixx?style=flat-square&labelColor=black&logo=go
[go-link]: go.mod
[badge-ci]: https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/docker-build.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions&logoColor=white&label=CI
[ci-link]: https://github.com/arumes31/vulfixx/actions/workflows/docker-build.yml
[badge-license]: https://img.shields.io/github/license/arumes31/vulfixx?style=flat-square&labelColor=black&logo=opensourceinitiative&logoColor=white
[license-link]: LICENSE
[badge-pkg]: https://img.shields.io/badge/GHCR-vulfixx-2496ed?style=flat-square&labelColor=black&logo=docker
[pkg-link]: https://github.com/arumes31/vulfixx/pkgs/container/vulfixx
[badge-stars]: https://img.shields.io/github/stars/arumes31/vulfixx?style=flat-square&labelColor=black&logo=github
[stars-link]: https://github.com/arumes31/vulfixx
