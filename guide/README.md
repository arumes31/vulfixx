[← Back to the README](../README.md)

<p align="center">
  <img src="../assets/readme/hero.svg?v=3" width="100%" alt="Vulfixx: CVE data from NVD, CISA KEV, EPSS, OSV and GitHub passes through a boolean alert filter and goes out as email digests, webhooks and RSS feeds">
</p>

<p align="center">
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/docker-build.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/docker-build.yml?branch=main&style=for-the-badge&logo=github" alt="Build Status"></a>
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/codeql.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/codeql.yml?branch=main&label=CodeQL&style=for-the-badge&logo=github" alt="CodeQL Status"></a>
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
```

The [quick start](../README.md#quick-start) has a command that writes a complete `.env` with random keys. To write it by hand, copy `.env.example` to `.env` and replace every placeholder:

| Variable | What to put there |
|----------|-------------------|
| `DB_PASSWORD` | The PostgreSQL password |
| `ENCRYPTION_KEY` | A random string of any length for data encrypted at rest |
| `SESSION_KEY` | A random 32-byte key for session signing |
| `CSRF_KEY` | A random 32-byte key. The application does not detect the example value, so make sure to replace it |
| `WEBHOOK_SECRET` | A random string. The webhook signing key of each user is derived from it |
| `REDIS_PASSWORD` | Optional: a random string that the Compose files set as password of their Redis |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` | Your SMTP server |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `ADMIN_TOTP_SECRET` | The seeded administrator (TOTP is mandatory, base32 secret) |

`openssl rand -hex 32` prints a value that fits each of the keys. The 32-byte keys can be 64 hex characters, base64 of 32 bytes, or 32 plain characters. For the TOTP secret, use `LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 32`.

`.env.example` selects cloud LLM providers. Without an API key, set `LLM_PROVIDER=none`, or `ollama` for the bundled local model.

Start the published images, or build them from the checkout:

```bash
docker compose -f docker-compose.ghcr.yml up -d   # images from the GitHub Container Registry
docker compose up -d --build                      # images built from the checkout
```

Add `app` to the end of either command to run without the Ollama container.

The application is then available at `http://localhost:8080`. Cookies are `Secure` by default. Chrome accepts them on `http://localhost`; for any other address, put a TLS-terminating reverse proxy in front (and set `TRUSTED_PROXIES`), or set `SECURE_COOKIE=false` for a local plain-HTTP test. All options are listed under [Configuration](#configuration).

<a id="ref-key-features"></a>
## Key Features

<a id="ref-threat-intelligence"></a>
### Threat intelligence
- **NVD sync** that saves its position and resumes after an interruption. OSV, GreyNoise and inTheWild data is refreshed after 30 days.
- **CISA KEV** synchronization, including the `knownRansomwareCampaignUse` flag, plus a curated list that maps well-known ransomware campaigns and threat actors to CVEs.
- **EPSS** exploit-prediction scores, **OSV** data and **GreyNoise** activity with stale-data detection.
- **Vendor advisories** from CISA, Microsoft, Cisco, Red Hat, Ubuntu and more (RSS 1.0, 2.0 and Atom), stored only when they match a known CVE.
- **Community signals**: Hacker News and Reddit discussions with a social heat score, and a GitHub "Buzz" meter for public PoCs.
- **CPE-based vendor and product detection** with categories (application, OS, hardware), multi-product JSONB storage backed by a GIN index, and vendor-name normalization (`microsoft_corp` → `Microsoft`).
- **CWE classification** with server-side name mapping for entries missing NVD metadata, and duplicate detection across sources.
- **Optional LLM extraction** of vendor, product and affected versions when NVD metadata is missing (see [Optional LLM extraction](#optional-llm-extraction)).

<a id="ref-prioritization-and-alerting"></a>
### Prioritization and alerting
- **Boolean alert filters** over `severity`/`cvss`, `epss`, `buzz`, `cisa` and case-insensitive `regex:` terms, combined with `&&` and `||`. Filters see the stored EPSS and KEV values, and a CVE that CISA added to KEV within the last 30 days is re-checked on the next sync, so `cisa = true` monitors fire for it (users already alerted about that CVE are not alerted twice).
- **Keywords** can list several products separated by commas; alerts, dashboard, CSV export and RSS all match each one.
- **Asset-linked monitoring** that maps CVEs to your infrastructure via keywords, with P0–P3 priorities.
- **Alert routing** to different channels by severity or risk profile.
- **Smart batching**: a Redis-backed buffer groups alerts into hourly or daily digests (clock-aligned, UTC), sent by scheduled asynq tasks to every email, webhook, Slack and Teams channel the monitor has enabled (browser push is not used for digests), and kept across restarts. A CVE with a CVSS score of 9.0 or higher is sent at once.
- **Actionable emails** with Acknowledge and Mute links, OSINT links, vendor advisories and risk gauges.
- **Webhooks** (generic, Slack, Teams) require HTTPS destinations and do not follow redirects. Destinations are checked against private address ranges, and generic webhooks carry an HMAC signature made with a key of your own, which the settings show. The signature in `X-Vulfixx-Signature` is the hex HMAC-SHA256 of `<X-Vulfixx-Timestamp>.<request body>`.
- Personal **RSS feeds**, authenticated by a token in the URL that you can regenerate in the settings.
- **Tiered quotas** for subscriptions and assets per user and team.

<a id="ref-analyst-workspace"></a>
### Analyst workspace
- High-density dashboard with interactive column sorting, multi-variable filtering, risk distribution and top-15 CWE charts, and a compact mode for large lists.
- Live activity stream (Server-Sent Events over Redis Pub/Sub) and a full audit log of status changes and acknowledgments.
- Teams: owners share an invite code, can replace it, and can remove members. Removing a member also replaces the code. Owners see the email addresses of the members.
- Guided onboarding tours and skeleton loading states.
- Public threat-intelligence pages with Schema.org JSON-LD, Open Graph tags, `sitemap.xml` and `robots.txt` for the top 1000 threats.

<a id="ref-operations"></a>
### Operations
- Self-healing health checks for the sync workers, Sentry error tracking and CI performance benchmarks.
- Dependabot updates for Go and npm.

<a id="ref-optional-llm-extraction"></a>
### Optional LLM extraction

Vulfixx can use Large Language Models to fill in vendor, product and version data when official NVD metadata is missing or incomplete. This is especially useful for older CVEs or non-standard reports. `LLM_PROVIDER` accepts a comma-separated fallback chain, for example `gemini,mistral`. `none` turns extraction off; the built-in rules then detect vendor and product.

**Local (Ollama)**
The Compose files default to **Ollama** for private, local, and free CPU-based extraction.
1. Remove `LLM_PROVIDER` from `.env` or set it to `ollama`, then start the services: `docker compose up -d`.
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
| Database | PostgreSQL 18 via [pgx](https://github.com/jackc/pgx) v5.13, migrations with Goose v3.30 |
| Cache, sessions, queue | Redis 8, [gorilla/sessions](https://github.com/gorilla/sessions) with a Redis store, [Asynq](https://github.com/hibiken/asynq) v0.26 |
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
  fetch_cves/         downloads NVD records for the LLM extraction benchmark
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
guide/                this reference
```

<a id="ref-configuration"></a>
## Configuration

The application is configured via environment variables, which Docker Compose reads from `.env`. Compose passes on only the variables listed in its `environment` section; add a line there for any other variable you need. The defaults below are those of the Compose files, or of the application where Compose sets none.

<details>
<summary><b>All application variables</b></summary>

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| **Database and Redis** | | | |
| `DB_HOST`, `DB_PORT` | `db`, `5432` | Outside Compose | PostgreSQL host and port |
| `DB_USER`, `DB_NAME` | `cveuser`, `cvetracker` | Outside Compose | PostgreSQL user and database |
| `DB_PASSWORD` | none | Yes | PostgreSQL password |
| `DB_SSLMODE` | `prefer` | No | `disable`, `prefer`, `require`, `verify-ca` or `verify-full` |
| `DB_REPLICA_HOST` | none | No | Read replica. `DB_REPLICA_PORT`, `_USER`, `_PASSWORD` and `_NAME` default to the primary's values |
| `REDIS_URL` | `redis:6379` | Outside Compose | `host:port`. The worker queue does not accept `redis://` or `rediss://` URLs |
| `REDIS_PASSWORD` | none | No | Redis password. The Compose files also set it on their own Redis |
| `REDIS_SENTINEL_MASTER`, `REDIS_SENTINEL_ADDRS` | none | No | Use Redis Sentinel: master name and comma-separated addresses |
| `REDIS_CLUSTER_ADDRS` | none | No | Use Redis Cluster: comma-separated addresses |
| **Keys and accounts** | | | |
| `ENCRYPTION_KEY` | none | Yes | Encrypts TOTP secrets, webhook URLs, feed tokens and team invite codes. Any random string. Changing it makes stored values unreadable |
| `SESSION_KEY` | none | Yes | Signs sessions, 32 bytes |
| `CSRF_KEY` | none | Yes | CSRF protection key, 32 bytes |
| `WEBHOOK_SECRET` | none | Yes | Master key for the webhook signing keys of the users. Changing it changes all of them |
| `ADMIN_EMAIL` | none (`admin@example.com` in `docker-compose.yml`) | Yes | Login of the seeded administrator, also gets the health alerts |
| `ADMIN_PASSWORD`, `ADMIN_TOTP_SECRET` | none | Yes | Password and base32 TOTP secret of the seeded administrator. Applied only when the account is created |
| `ADMIN_FORCE_RESET` | `false` | No | `true` overwrites the password and TOTP secret of the existing administrator at startup. Remove it again afterwards |
| **Web** | | | |
| `APP_ENV` | `production` | No | `development` relaxes the checks, logs as text and at debug level. Local work only |
| `PORT` | `8080` | No | Port the server listens on |
| `BASE_URL` | `http://localhost:8080` | In production | Public address, used for links in mails, feeds and pages |
| `SECURE_COOKIE` | `true` | No | `false` allows cookies over plain HTTP. Local tests only |
| `TRUSTED_PROXIES` | loopback only | Behind a proxy | Comma-separated IP addresses or CIDR ranges whose forwarding headers are trusted. List only your proxy: a client inside a trusted range can fake its address |
| `ENABLE_CLOUDFLARE_PROXY` | `false` | No | `true` reads the client address from `CF-Connecting-IP` when the request comes from a trusted proxy |
| `ALLOWED_ORIGINS` | none | No | Other sites that may call the application from a browser (CORS), comma-separated |
| `SENTRY_DSN` | none | No | Sends errors and request traces to Sentry |
| **Mail and webhooks** | | | |
| `SMTP_HOST`, `SMTP_PORT` | `smtp.example.com`, `587` | For mail | SMTP server |
| `SMTP_USER` | `user@example.com` | For mail | SMTP user |
| `SMTP_PASS` | none | Yes | SMTP password. Must not be empty, even without mail |
| `SMTP_MAILFROM` | value of `SMTP_USER` | No | Sender address |
| `EMAIL_DOMAIN_BLACKLIST` | common disposable domains | No | Comma-separated mail domains that get no mail |
| `ALLOWED_WEB_PORTS` | none | No | Webhook ports allowed in addition to 443, comma-separated |
| `WEBHOOK_INCLUDE_USER_EMAIL` | `false` | No | `true` adds the user's address to generic webhook payloads |
| **Data sources** | | | |
| `NVD_API_KEY` | none | No | Raises the NVD limit from 5 to 50 requests per 30 seconds |
| `NVD_API_URL`, `INTHEWILD_API_URL` | public endpoints | No | Alternative endpoints |
| `GITHUB_TOKEN` | none | No | Raises the GitHub API limits for exploit counts and advisories |
| **LLM extraction** | | | |
| `LLM_PROVIDER` | `ollama` | No | Comma-separated chain of `gemini` (or `gemini31flashlite`), `gemini35flash`, `gemini3flash`, `mistral`, `openai` and `ollama`; `none` turns it off. The application default without Compose is `gemini31flashlite,mistral` |
| `LLM_ENDPOINT`, `LLM_MODEL` | `http://ollama:11434`, `phi3-vulfixx` | No | Ollama server and model |
| `LLM_TIMEOUT` | `600` | No | Seconds per extraction |
| `LLM_DEBUG` | `false` | No | Logs raw prompts and responses |
| `GEMINI_API_KEY` | none | For Gemini | Google AI Studio key |
| `GEMINI_MODEL` | `gemini-3.1-flash-lite` | No | Model of the `gemini` provider |
| `GEMINI_API_VERSION` | `v1beta` | No | Must be `v1beta` for structured output |
| `GEMINI_RPM`, `GEMINI_RPD` | `15`, `500` | No | Requests per minute and per UTC day. `0` per day turns the daily limit off |
| `GEMINI35FLASH_MODEL`, `_RPM`, `_RPD` | `gemini-3.5-flash`, `5`, `20` | No | Same settings for the `gemini35flash` provider |
| `GEMINI3FLASH_MODEL`, `_RPM`, `_RPD` | `gemini-3-flash-preview`, `5`, `20` | No | Same settings for the `gemini3flash` provider |
| `MISTRAL_API_KEY` | none | For Mistral | Mistral key |
| `MISTRAL_MODEL`, `MISTRAL_ENDPOINT` | `mistral-small-latest`, `https://api.mistral.ai/v1` | No | Mistral model and API address |
| `OPENAI_ENDPOINT` | none | For `openai` | Base URL of an OpenAI-compatible API |
| `OPENAI_MODEL`, `OPENAI_API_KEY` | `kilo-auto/free`, none | No | Model and optional key |

</details>

<a id="ref-ollama-server-tuning-ollama-container-only"></a>
### Ollama Server Tuning (Ollama container only)

| Variable | Description | Default |
|----------|-------------|---------|
| `OLLAMA_KEEP_ALIVE` | How long the model stays in RAM (e.g., `24h`) | `24h` |
| `OLLAMA_LOAD_TIMEOUT` | Max time allowed for model loading/ops | `600s` |
| `OLLAMA_NUM_PARALLEL` | Concurrent request slots | `4` |
| `OLLAMA_MAX_LOADED_MODELS` | Max models kept in memory | `1` |

> **Placeholders are rejected.** Outside `APP_ENV=development` the application refuses to start while `DB_PASSWORD`, `SESSION_KEY`, `WEBHOOK_SECRET`, `ENCRYPTION_KEY`, `ADMIN_PASSWORD` or `ADMIN_TOTP_SECRET` still hold a value from `.env.example`. The example `CSRF_KEY` and `SMTP_PASS` are not detected.

<a id="ref-development-workflow"></a>
## Development Workflow

For local development you need [Go 1.27.5](https://go.dev/dl/), or Docker to run the Go tools. Node.js is needed only when classes in `templates/` or `input.css` change: `npm ci`, then `npx tailwindcss -i ./input.css -o ./static/css/main.css --minify` rebuilds the stylesheet the pages load.

1. Branch from `main`. Nothing is committed to `main` directly.
2. Make the change with its tests and run `./scripts/pre-push.sh` (golangci-lint plus `go test -short ./...`).
3. Open a pull request. CI (`.github/workflows/docker-build.yml`) runs three jobs at once: the test suite with the race detector and the benchmarks; lint, gosec, govulncheck, osv-scanner, a dead-code check and a licence check; and the image build with a Trivy scan. Images are published only when all three pass. CodeQL, gitleaks and a dependency review run as separate workflows. Advisory AI reviews comment on the pull request.
4. Merge once CI is green and review findings are resolved. Pushes to `main` publish `latest`, `edge` and `sha-<short>` for amd64 and arm64; tags `v*.*.*` publish `X.Y.Z` and `X.Y`. A push that only changes Markdown, `LICENSE` or issue forms publishes nothing.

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
- Templates use `html/template` auto-escaping. Inline scripts carry the per-request CSP nonce. Inline styles are blocked: put rules into `input.css`. JavaScript, CSS and fonts are served from `static/`, not from CDNs.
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

- **Accounts**: Argon2id password hashing, TOTP with replay protection, TOTP secrets, webhook addresses, feed tokens and team invite codes encrypted at rest, emailed tokens stored in the database as hashes only, per-network and per-account limits on login, second-factor and re-authentication attempts, session rotation on login and revocation on password or email change.
- **Sessions**: server-side in Redis, `HttpOnly`, `Secure`, `SameSite=Lax` cookies, at most three concurrent sessions per user. A session ends at the latest 30 days after the login. A revoked session cannot be restored by a request that was still running.
- **Requests**: CSRF protection on every state-changing request, rate limiting on every application route, request body size limits, a Content Security Policy without inline scripts or styles (scripts of a page carry a nonce), HSTS and the other standard security headers.
- **Emailed links** (verification, email change, alert actions) open a confirmation page; only the button on it changes anything, so mail scanners that prefetch links cannot trigger them. Verifying an address also needs the password of the registration, because anyone can register an address that is not theirs.
- **Outbound**: webhook targets are checked at connection time against private and metadata address ranges, and deliveries are signed with a key per user (`X-Vulfixx-Signature`).
- **Container**: `scratch` image, non-root user, read-only filesystem, all capabilities dropped. The Compose files do not publish PostgreSQL or Redis on the host, and the Ollama container cannot reach them.
- **Database**: statements of web requests end after 30 seconds and use their own connection pool (up to 15 connections, next to 25 for the background jobs). Behind PgBouncer, use session pooling: the limit is set once for each connection.
- **Privacy**: activity log entries (which hold IP address and user agent) and notification delivery logs are deleted after 90 days. Deleting an account removes its data, and teams left without members are deleted with it. A team that loses its last owner gets its longest-standing member as owner. Digests go to the address the account has when they are sent.

<a id="ref-audit-history"></a>
### Audit history

- **December 2026**: full review of authentication, input handling, workers, database and infrastructure. Fixed: a memory exhaustion through `regex:` filters, unbounded JSON bodies on the subscription endpoints, unthrottled password and TOTP checks on the settings forms, emailed links that acted on a plain GET, a threat-intel feed fetched from an unregistered GitHub namespace (removed), unescaped CVE text in Slack and Teams alerts, plaintext TOTP secrets, unenforced log retention, orphaned teams after account deletion, revoked sessions that a running request could restore, team access that could not be withdrawn, unlimited mails through repeated registration, one webhook key for all users, tokens stored in plaintext, and six Go standard-library advisories (Go 1.27.5).
- **April 2026**: static analysis (`gosec`), dependency scanning (`govulncheck`) and manual testing of the public surface. Fixed: tokens in URL paths, CSP nonces for inline scripts, SMTP header injection, SSRF checks in the sync workers.

Known limits: the registration captcha is a simple sum in an image and only slows down casual abuse (rate limits are the real control); the personal RSS feed token is part of the feed URL, so regenerate it in the settings if the URL leaks; with the bundled Compose files the application connects to PostgreSQL as the database superuser.

<a id="ref-contributing"></a>
## Contributing

Contributions are welcome. [CONTRIBUTING.md](../CONTRIBUTING.md) has the short version. Open an issue first for larger changes, then follow the [Development Workflow](#development-workflow) and the [Coding Standards](#coding-standards). Good files to read before writing code:

- a handler with ownership checks and JSON plus form responses: [`internal/web/subscription_handlers.go`](../internal/web/subscription_handlers.go)
- a sync worker with a transaction, a size-limited fetch and a Redis lock: [`internal/worker/sync_cisa.go`](../internal/worker/sync_cisa.go)
- a table-driven handler test: [`internal/web/login_guard_test.go`](../internal/web/login_guard_test.go)

Report security issues through [SECURITY.md](../SECURITY.md), not through public issues.

<a id="ref-license"></a>
## License

This project is licensed under the [MIT License](../LICENSE).
