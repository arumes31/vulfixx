[← Back to the README](../README.md)

<p align="center">
  <img src="../assets/readme/hero.svg?v=2" width="100%" alt="Vulfixx: CVE data from NVD, CISA KEV, EPSS, OSV and GitHub passes through a boolean alert filter and goes out as email digests, webhooks and RSS feeds">
</p>

<p align="center">
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/docker-build.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/docker-build.yml?branch=main&style=for-the-badge&logo=github" alt="Build Status"></a>
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/codeql.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/codeql.yml?branch=main&label=CodeQL&style=for-the-badge&logo=github" alt="CodeQL Status"></a>
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/go-licenses.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/go-licenses.yml?branch=main&label=Licenses&style=for-the-badge&logo=github" alt="License Check Status"></a>
  <img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=for-the-badge&logo=go" alt="Go Version">
  <a href="../LICENSE"><img src="https://img.shields.io/github/license/arumes31/vulfixx?style=for-the-badge" alt="License"></a>
</p>

<a id="ref-vulfixx"></a>
# Vulfixx

Vulfixx is a self-hosted CVE tracker written in Go. It syncs new vulnerabilities from the NIST NVD, enriches them with CISA KEV, EPSS, OSV, GreyNoise, vendor advisories and community signals, maps them to your assets, and sends only the alerts that match your filters.

```text
severity > 8 && epss > 0.1        # alert on critical CVEs that are likely to be exploited
cisa = true || buzz > 5           # or on anything in CISA KEV / with public PoCs on GitHub
```

**Contents:** [Getting Started](#getting-started) · [Key Features](#key-features) · [Architecture](#project-architecture) · [Technology Stack](#technology-stack) · [Project Structure](#project-structure) · [Configuration](#configuration) · [Development Workflow](#development-workflow) · [Coding Standards](#coding-standards) · [Testing](#testing) · [Security](#security) · [Contributing](#contributing) · [License](#license)

<a id="ref-getting-started"></a>
## Getting Started

You need [Docker](https://www.docker.com/get-started) with [Docker Compose](https://docs.docker.com/compose/install/).

```bash
git clone https://github.com/arumes31/vulfixx.git
cd vulfixx
cp .env.example .env   # then replace every placeholder, see below
docker compose up --build
```

Docker Compose reads `.env` and refuses to start until these variables are set. The application itself then rejects the example placeholders, so each one needs a real value:

| Variable | What to put there |
|----------|-------------------|
| `DB_PASSWORD` | The PostgreSQL password |
| `ENCRYPTION_KEY` | A random 32-byte key for data encrypted at rest |
| `SESSION_KEY` | A random 32-byte key for session signing |
| `CSRF_KEY` | A random string of exactly 32 bytes |
| `WEBHOOK_SECRET` | A random string used to sign outgoing webhooks |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` | Your SMTP server |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `ADMIN_TOTP_SECRET` | The seeded administrator (TOTP is mandatory, base32 secret) |

`openssl rand -base64 24` prints a 32-character value that fits each of the keys.

Prefer the pre-built image from the GitHub Container Registry?

```bash
docker compose -f docker-compose.ghcr.yml up
```

The application is then available at `http://localhost:8080`. Cookies are `Secure` by default, so put a TLS-terminating reverse proxy in front (and set `TRUSTED_PROXIES`), or set `SECURE_COOKIE=false` for a local plain-HTTP test. All options are listed under [Configuration](#configuration).

<a id="ref-key-features"></a>
## Key Features

<a id="ref-threat-intelligence"></a>
### Threat intelligence
- **NVD sync** with batch processing (200 CVEs per run) and automated 30-day refresh cycles for existing records.
- **CISA KEV** synchronization, including the `knownRansomwareCampaignUse` flag, plus a curated list that maps well-known ransomware campaigns and threat actors to CVEs.
- **EPSS** exploit-prediction scores, **OSV** data and **GreyNoise** activity with stale-data detection.
- **Vendor advisories** from CISA, Microsoft, Cisco, Red Hat, Ubuntu and more (RSS 1.0, 2.0 and Atom), stored only when they match a known CVE.
- **Community signals**: Hacker News and Reddit discussions with a social heat score, and a GitHub "Buzz" meter for public PoCs.
- **CPE-based vendor and product detection** with categories (application, OS, hardware), multi-product JSONB storage backed by a GIN index, and vendor-name normalization (`microsoft_corp` → `Microsoft`).
- **CWE classification** with server-side name mapping for entries missing NVD metadata, and duplicate detection across sources.
- **Optional LLM extraction** of vendor, product and affected versions when NVD metadata is missing (see [LLM Intelligence](#-llm-intelligence-optional)).

<a id="ref-prioritization-and-alerting"></a>
### Prioritization and alerting
- **Boolean alert filters** over `severity`/`cvss`, `epss`, `buzz`, `cisa` and case-insensitive `regex:` terms, combined with `&&` and `||`. Filters see the stored EPSS and KEV values, and a CVE that CISA added to KEV within the last 30 days is re-checked on the next sync, so `cisa = true` monitors fire for it (users already alerted about that CVE are not alerted twice).
- **Keywords** can list several products separated by commas; alerts, dashboard, CSV export and RSS all match each one.
- **Asset-linked monitoring** that maps CVEs to your infrastructure via keywords, with P0–P3 priorities.
- **Alert routing** to different channels by severity or risk profile.
- **Smart batching**: a Redis-backed buffer groups alerts into hourly or daily digests (clock-aligned, UTC), sent by scheduled asynq tasks to every email, webhook, Slack and Teams channel the monitor has enabled (browser push is not used for digests), and kept across restarts.
- **Actionable emails** with Acknowledge and Mute links, OSINT links, vendor advisories and risk gauges.
- **Webhooks** (generic, Slack, Teams) require HTTPS destinations and do not follow redirects. They use SSRF/DNS protection and HMAC signatures, and token-authenticated personal **RSS feeds**.
- **Tiered quotas** for subscriptions and assets per user and team.

<a id="ref-analyst-workspace"></a>
### Analyst workspace
- High-density dashboard with interactive column sorting, multi-variable filtering, risk distribution and top-15 CWE charts, and a compact mode for large lists.
- Live activity stream (Server-Sent Events over Redis Pub/Sub) and a full audit log of status changes and acknowledgments.
- Teams, guided onboarding tours and skeleton loading states.
- Public threat-intelligence pages with Schema.org JSON-LD, Open Graph tags, `sitemap.xml` and `robots.txt` for the top 1000 threats.

<a id="ref-operations"></a>
### Operations
- Self-healing health checks for the sync workers, Sentry error tracking and CI performance benchmarks.
- Dependabot updates for Go and npm.

<a id="ref-optional-llm-extraction"></a>
### Optional LLM extraction

Vulfixx can use Large Language Models to fill in vendor, product and version data when official NVD metadata is missing or incomplete. This is especially useful for older CVEs or non-standard reports. `LLM_PROVIDER` accepts a comma-separated fallback chain, for example `gemini,mistral`.

**Local (Ollama)**
By default, Vulfixx uses **Ollama** for private, local, and free CPU-based extraction.
1. Start the services: `docker compose up -d`.
2. On first start, the `ollama` container pulls `qwen2.5:3b` and builds the tuned extraction model from it. The model keeps the name `phi3-vulfixx` (the default `LLM_MODEL`) for configuration compatibility. Follow progress with `docker compose logs -f ollama`.
3. The worker then automatically uses the local model for any CVE missing vendor/product data.

**Cloud (Gemini or Mistral)**
If you prefer higher accuracy and speed, use **Google Gemini** or **Mistral**:
1. Obtain an API key from Google AI Studio or Mistral.
2. Set `LLM_PROVIDER=gemini` and `GEMINI_API_KEY=your_key` (or `LLM_PROVIDER=mistral` and `MISTRAL_API_KEY=your_key`) in your environment.

**OpenAI-compatible endpoint**
You can also use custom/local endpoints compatible with the OpenAI Chat Completions API (such as local LLM proxies or custom workspaces):
1. Configure `LLM_PROVIDER=openai` in your environment.
2. Set `OPENAI_ENDPOINT` (required, no default; e.g. `https://your-openai-compatible-host/v1`), `OPENAI_MODEL` (e.g. `kilo-auto/free`), and `OPENAI_API_KEY` (optional).

<a id="ref-project-architecture"></a>
## Project Architecture

One Go binary runs the web server and the background workers. PostgreSQL holds all durable data; Redis holds sessions, rate-limit counters, the alert digest buffer and the Asynq task queue.

```mermaid
flowchart LR
  subgraph Sources
    NVD[NIST NVD]
    KEV[CISA KEV]
    EPSS[FIRST EPSS]
    INTEL[OSV · GreyNoise · GitHub PoCs<br/>vendor RSS · community signals]
  end
  Sources --> W[Sync workers]
  W --> DB[(PostgreSQL)]
  W -. missing vendor/product .-> LLM[LLM extraction<br/>Ollama · Gemini · Mistral · OpenAI]
  LLM --> DB
  DB --> F{Subscriptions,<br/>assets & filters}
  F --> Q[Asynq queue + Redis buffer]
  Q --> OUT[Email digests · Webhooks]
  DB --> UI[Dashboard · RSS · public SEO pages]
```

- **Web layer** (`internal/web`): chi router, server-rendered `html/template` pages, session and CSRF handling, rate limiting, security headers.
- **Worker layer** (`internal/worker`): periodic sync loops guarded by Redis locks, alert evaluation, digest buffering and multi-channel delivery. Sync runs are wrapped in database transactions and stop cleanly on shutdown.
- **Data layer** (`internal/db`): `pgxpool` connection pool (optional read replica) and [Goose](https://github.com/pressly/goose) migrations embedded in the binary and applied at startup.

<details>
<summary><b>Key files by layer</b></summary>

<a id="ref-web-layer-internalweb"></a>
### Web Layer (`internal/web`)
- **`base.go`**: Core middlewares (Auth, Admin, Proxy, Security), template rendering, and global stats caching.
- **`auth_handlers.go`**: User identity, registration, and email verification.
- **`dashboard_handlers.go`**: CVE monitoring, interactive sorting, status updates, and notes management.
- **`subscription_handlers.go`**: Keyword subscriptions, RSS feeds, and alert actions.
- **`asset_handlers.go`**: IT Asset inventory and keyword mapping.
- **`activity_handlers.go`**: Audit logging and JSON activity exports.
- **`alert_handlers.go`**: Chronological notification history.
- **`admin_handlers.go`**: Administrative user management.

<a id="ref-worker-layer-internalworker"></a>
### Worker Layer (`internal/worker`)
- **`alert_worker.go`**: Subscription matching and multi-variable filtering for CVE alerts.
- **`alert_buffer.go`**: Redis-backed digest buffers per user and aggregation mode, flushed by scheduled asynq tasks. A flush moves its batch to an in-flight key until delivery outcomes are recorded, and only failed channel deliveries are retried.
- **`notifier.go`**: Multi-channel dispatcher (Email, Webhooks) with SSRF/DNS protection.
- **`email_worker.go`**: Verification and email-change message rendering and SMTP delivery.
- **`sync_nvd.go`**: NVD CVE data synchronization with incremental backoff.
- **`sync_github.go`**: GitHub Social Buzz and PoC discovery tracking.
- **`sync_cisa.go`**: Automated CISA KEV catalog synchronization with high-visibility extraction of ransomware campaign flags (`cisa_ransomware`).
- **`sync_threat_intel.go`**: Curated mapping of ransomware campaigns and threat actors to CVE records. It makes no outbound request.
- **`sync_advisory_rss.go`**: Generalized multi-format synchronization (RSS 1.0, 2.0, and Atom) for official bulletins from CISA, Microsoft, AWS, VMware, Oracle, GitHub, CERT-EU, FortiGuard, Cisco, Red Hat, Ubuntu, and ZDI. Implements a **"matched-only" policy** via `processAdvisoryFeed` (must contain valid CVE-ID) and `integrateAdvisoryCVE` (only syncs if the CVE already exists in the database) to prevent data bloat.
- **`sync_epss.go`**: Probability-based risk scoring (FIRST EPSS).
- **`cron_worker.go`**: Intelligence enrichment loop: fills missing vendor/product data every 24 hours (every 4 hours while more than 5,000 CVEs lack it) and handles on-demand enrichment requests.

</details>

<a id="ref-technology-stack"></a>
## Technology Stack

| Area | Technology |
|------|------------|
| Language | Go 1.27.5 |
| HTTP | [chi](https://github.com/go-chi/chi) v5.5, `html/template`, [filippo.io/csrf](https://pkg.go.dev/filippo.io/csrf), [rs/cors](https://github.com/rs/cors), [ulule/limiter](https://github.com/ulule/limiter) |
| Database | PostgreSQL 15 via [pgx](https://github.com/jackc/pgx) v5.11, migrations with Goose v3.29 |
| Cache, sessions, queue | Redis 7, [gorilla/sessions](https://github.com/gorilla/sessions) with a Redis store, [Asynq](https://github.com/hibiken/asynq) v0.26 |
| Authentication | Argon2id (`golang.org/x/crypto`), TOTP ([pquerna/otp](https://github.com/pquerna/otp)) |
| Frontend | Tailwind CSS v4.3 (built at image build time), vanilla JavaScript, Chart.js (vendored, no CDN) |
| LLM (optional) | Ollama, Google Gemini (`google.golang.org/genai`), Mistral, any OpenAI-compatible endpoint |
| Observability | `log/slog` (JSON in production), Sentry |
| Packaging | Multi-stage Docker build onto `scratch`, non-root, read-only root filesystem, Docker Compose |
| CI | GitHub Actions: golangci-lint v2, gosec, govulncheck, osv-scanner, CodeQL, gitleaks, Trivy |

<a id="ref-project-structure"></a>
## Project Structure

```text
cmd/
  cve-tracker/        main binary: web server and workers
  healthcheck/        container health probe
  fetch_cves/, test_llms/, improve_llm/   LLM extraction benchmark tooling
internal/
  auth/               registration, login, Argon2id, email change, admin seeding
  config/             environment configuration and validation
  db/                 connection pools, Redis, embedded SQL migrations
  llm/                vendor/product extraction clients
  models/             CVE, user and subscription models
  security/           AES-GCM encryption, SSRF checks, log redaction
  web/                router, handlers, middlewares, sessions
  worker/             sync loops, alert evaluation, notifier
templates/            server-rendered HTML pages
static/               built CSS, fonts, vendored JavaScript
addons/ollama-init/   Ollama image that builds the tuned extraction model
scripts/pre-push.sh   local lint and test run
docs/                 integration notes and plans
```

<a id="ref-configuration"></a>
## Configuration

The application is configured via environment variables, which `docker-compose.yml` reads from `.env`. Compose requires `DB_PASSWORD`, `ENCRYPTION_KEY`, `SESSION_KEY`, `CSRF_KEY`, `WEBHOOK_SECRET`, `SMTP_PASS`, `ADMIN_PASSWORD` and `ADMIN_TOTP_SECRET` in every `APP_ENV`; the defaults below apply to the remaining variables.

<details>
<summary><b>All application variables</b></summary>

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_HOST` | PostgreSQL host | `db` |
| `DB_PORT` | PostgreSQL port | `5432` |
| `DB_USER` | PostgreSQL user | `cveuser` |
| `DB_PASSWORD`| PostgreSQL password | `cvepass` |
| `DB_NAME` | PostgreSQL database name | `cvetracker` |
| `DB_SSLMODE` | PostgreSQL SSL mode (`disable`, `prefer`, `require`, `verify-full`) | `prefer` |
| `REDIS_URL`| Redis connection URL | `redis:6379` |
| `SMTP_HOST`| External SMTP server | `smtp.example.com` |
| `SMTP_PORT`| SMTP server port | `587` |
| `SMTP_USER`| SMTP username | `user@example.com` |
| `SMTP_PASS`| SMTP password (required in production; no default in docker-compose) | `(empty)` |
| `SMTP_MAILFROM`| Sender address for emails (defaults to `SMTP_USER`) | `alerts@example.com` |
| `SESSION_KEY`| Session signing key | `supersecretkey...` |
| `CSRF_KEY` | CSRF protection key (32 bytes) | `0123456789...` |
| `ENCRYPTION_KEY` | Key for data encrypted at rest (TOTP secrets, encrypted config values). Required by Compose. Changing it invalidates stored TOTP secrets | `(empty)` |
| `WEBHOOK_SECRET` | HMAC key for signing outgoing webhooks (`X-Vulfixx-Signature`, required by Compose) | `(empty)` |
| `SECURE_COOKIE` | Secure cookie flag. Set `false` only for local plain-HTTP testing | `true` |
| `BASE_URL` | Application base URL | `http://localhost:8080` |
| `ADMIN_EMAIL`| Seed administrator email | `admin@example.com` |
| `ADMIN_PASSWORD`| Seed administrator password | `change-me` |
| `ADMIN_TOTP_SECRET`| Seed administrator TOTP secret (base32) | `YOUR_SECRET` |
| `ADMIN_FORCE_RESET`| Overwrite the existing admin password/TOTP secret from the env on startup (seed values are otherwise only applied when the admin is first created) | `false` |
| `NVD_API_KEY`| NIST NVD API Key (for higher rate limits) | `(empty)` |
| `NVD_API_URL`| Custom NVD API endpoint (optional) | `https://...` |
| `APP_ENV` | Application environment (`development`, `production`). `docker-compose.yml` now also defaults to `production`; set `development` explicitly for local work | `production` |
| `PORT` | Application server port | `8080` |
| `SENTRY_DSN` | Sentry DSN for error reporting | `(empty)` |
| `LLM_PROVIDER`| LLM provider chain, comma-separated (`ollama`, `gemini`, `mistral`, `openai`) | `ollama` |
| `LLM_ENDPOINT`| API endpoint for local LLM (Ollama) | `http://ollama:11434` |
| `LLM_MODEL` | Model name for Ollama (e.g. `phi3-vulfixx`, `llama3`) | `phi3-vulfixx` |
| `LLM_TIMEOUT` | Intelligence extraction timeout (seconds) | `600` |
| `GEMINI_API_KEY`| API Key for Google Gemini provider | `(empty)` |
| `GEMINI_MODEL` | Gemini model version | `gemini-3.1-flash-lite` |
| `GEMINI_API_VERSION`| API version for Google Gemini provider (must be `v1beta` for structured output) | `v1beta` |
| `GEMINI_RPM` | Free-tier requests-per-minute used to pace Gemini calls (raise for paid tiers / higher-limit models) | `15` |
| `GEMINI_RPD` | Free-tier requests-per-day hard ceiling, tracked in Redis per UTC day (`0` disables; raise for paid tiers) | `500` |
| `MISTRAL_API_KEY`| API Key for Mistral AI provider | `(empty)` |
| `MISTRAL_MODEL` | Mistral model (e.g. `mistral-small-latest`) | `mistral-small-latest` |
| `MISTRAL_ENDPOINT`| Mistral API base URL | `https://api.mistral.ai/v1` |
| `OPENAI_API_KEY`| API Key for OpenAI Compatible provider | `(empty)` |
| `OPENAI_MODEL` | Model name for OpenAI Compatible provider | `kilo-auto/free` |
| `OPENAI_ENDPOINT`| Endpoint for OpenAI Compatible provider (required when `openai` is in `LLM_PROVIDER`) | `(empty)` |
| `LLM_DEBUG` | Enable raw LLM prompt/response logging (`true`/`false`) | `false` |

</details>

<a id="ref-ollama-server-tuning-ollama-container-only"></a>
### Ollama Server Tuning (Ollama container only)

| Variable | Description | Default |
|----------|-------------|---------|
| `OLLAMA_KEEP_ALIVE` | How long the model stays in RAM (e.g., `24h`) | `24h` |
| `OLLAMA_LOAD_TIMEOUT` | Max time allowed for model loading/ops | `600s` |
| `OLLAMA_NUM_PARALLEL` | Concurrent request slots | `4` |
| `OLLAMA_MAX_LOADED_MODELS` | Max models kept in memory | `1` |
| `OLLAMA_DEBUG` | Enable verbose Ollama server logs | `1` |

> **Placeholders are rejected.** Outside `APP_ENV=development` the application refuses to start while `DB_PASSWORD`, `SESSION_KEY`, `WEBHOOK_SECRET`, `ENCRYPTION_KEY`, `ADMIN_PASSWORD` or `ADMIN_TOTP_SECRET` still hold a value from `.env.example`.

<a id="ref-development-workflow"></a>
## Development Workflow

For local development you need [Go 1.27.5](https://go.dev/dl/) and Node.js for the Tailwind CSS build (`npm run build`, or `npm run watch`).

1. Branch from `main`. Nothing is committed to `main` directly.
2. Make the change with its tests and run `./scripts/pre-push.sh` (golangci-lint plus `go test -short ./...`).
3. Open a pull request. CI (`.github/workflows/docker-build.yml`) runs lint, gosec, govulncheck, osv-scanner and the test suite with the race detector, then builds the image and scans it with Trivy. CodeQL, gitleaks, a licence check, a dead-code check and a dependency review run as separate workflows. Advisory AI reviews comment on the pull request.
4. Merge once CI is green and review findings are resolved. Pushes to `main` publish `ghcr.io/arumes31/vulfixx:latest`; tags `v*.*.*` publish a release image.

To run the CI pipeline locally with [act](https://github.com/nektos/act): `act`, or one job with `act -j test`.

Database changes go in a new numbered file under `internal/db/sql/migrations/`; migrations run automatically at startup. With the `goose` CLI you can inspect them:

```bash
goose -dir internal/db/sql/migrations postgres "host=localhost user=youruser dbname=yourdb sslmode=disable" status
```

`package.json` pins Tailwind CLI's `@parcel/watcher` dependency to 2.6.0, which removes micromatch/braces and the unpatched GHSA-vfj7-8cjw-p6xm. Remove the override once Tailwind CLI selects a safe watcher itself.

<a id="ref-coding-standards"></a>
## Coding Standards

- Code is formatted with `gofmt` and must pass `golangci-lint` v2 (configuration in [`.golangci.yml`](../.golangci.yml)) and `gosec`.
- SQL is always parameterized through `pgx`. Dynamic parts such as sort columns come from allow-lists, never from request values.
- Every query on user data is scoped by `user_id` or a checked team membership.
- Templates use `html/template` auto-escaping. Inline scripts carry the per-request CSP nonce. JavaScript, CSS and fonts are served from `static/`, not from CDNs.
- Outbound requests to user-supplied URLs go through the SSRF-checked client; remote response bodies are read through a size limit.
- New logging uses `log/slog`. Secrets, tokens and full email addresses are not logged (`security.MaskEmail`).
- Comments explain why, not what.

<a id="ref-testing"></a>
## Testing

```bash
go test ./...            # full suite
go test -short ./...     # fast subset used by the pre-push script
go test -race ./...      # race detector, needs CGO and a C compiler
./test_perf.sh           # dashboard handler benchmark
```

Tests need no running services: PostgreSQL is mocked with [pgxmock](https://github.com/pashagolub/pgxmock) and Redis with [miniredis](https://github.com/alicebob/miniredis). Handlers are exercised through `httptest`; `internal/web/test_helper.go` provides the shared app, parsed templates and in-memory Redis. Tests live next to the code as `*_test.go`, with a fuzz test for the model scanners and benchmarks for the hot handlers.

Without a local Go toolchain, run the suite in Docker:

```bash
docker run --rm -v "$PWD:/src" -w /src golang:1.27.5 go test ./...
```

<a id="ref-security"></a>
## Security

Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).

What the application does to protect a deployment:

- **Accounts**: Argon2id password hashing, TOTP with replay protection, TOTP secrets encrypted at rest, per-network and per-account limits on login, second-factor and re-authentication attempts, session rotation on login and revocation on password or email change.
- **Sessions**: server-side in Redis, `HttpOnly`, `Secure`, `SameSite=Lax` cookies, at most three concurrent sessions per user.
- **Requests**: CSRF protection on every state-changing request, rate limiting on every application route, request body size limits, a nonce-based Content Security Policy, HSTS and the other standard security headers.
- **Emailed links** (verification, email change, alert actions) open a confirmation page; only the button on it changes anything, so mail scanners that prefetch links cannot trigger them.
- **Outbound**: webhook targets are checked at connection time against private and metadata address ranges, and deliveries are HMAC-signed (`X-Vulfixx-Signature`).
- **Container**: `scratch` image, non-root user, read-only filesystem, all capabilities dropped. `docker-compose.ghcr.yml` does not publish PostgreSQL or Redis on the host.
- **Privacy**: activity log entries (which hold IP address and user agent) and notification delivery logs are deleted after 90 days. Deleting an account removes its data, and teams left without members are deleted with it.

<a id="ref-audit-history"></a>
### Audit history

- **December 2026**: full review of authentication, input handling, workers, database and infrastructure. Fixed: a memory exhaustion through `regex:` filters, unbounded JSON bodies on the subscription endpoints, unthrottled password and TOTP checks on the settings forms, emailed links that acted on a plain GET, a threat-intel feed fetched from an unregistered GitHub namespace (removed), unescaped CVE text in Slack and Teams alerts, plaintext TOTP secrets, unenforced log retention, orphaned teams after account deletion, and six Go standard-library advisories (Go 1.27.5).
- **April 2026**: static analysis (`gosec`), dependency scanning (`govulncheck`) and manual testing of the public surface. Fixed: tokens in URL paths, CSP nonces for inline scripts, SMTP header injection, SSRF checks in the sync workers.

Known limits: the registration captcha is a plain arithmetic challenge and only slows down casual abuse (rate limits are the real control); the personal RSS feed token is part of the feed URL and cannot be rotated from the UI; with the bundled Compose files the application connects to PostgreSQL as the database superuser.

<a id="ref-contributing"></a>
## Contributing

Contributions are welcome. Open an issue first for larger changes, then follow the [Development Workflow](#development-workflow) and the [Coding Standards](#coding-standards). Good files to read before writing code:

- a handler with ownership checks and JSON plus form responses: [`internal/web/subscription_handlers.go`](../internal/web/subscription_handlers.go)
- a sync worker with a transaction, a size-limited fetch and a Redis lock: [`internal/worker/sync_cisa.go`](../internal/worker/sync_cisa.go)
- a table-driven handler test: [`internal/web/login_guard_test.go`](../internal/web/login_guard_test.go)

Report security issues through [SECURITY.md](../SECURITY.md), not through public issues.

<a id="ref-license"></a>
## License

This project is licensed under the [MIT License](../LICENSE).
