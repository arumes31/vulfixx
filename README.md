<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="Vulfixx: CVE data from NVD, CISA KEV, EPSS, OSV and GitHub passes through a boolean alert filter and goes out as email digests, webhooks and RSS feeds">
</p>

<p align="center">
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/docker-build.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/docker-build.yml?branch=main&style=for-the-badge&logo=github" alt="Build Status"></a>
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/codeql.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/codeql.yml?branch=main&label=CodeQL&style=for-the-badge&logo=github" alt="CodeQL Status"></a>
  <a href="https://github.com/arumes31/vulfixx/actions/workflows/go-licenses.yml"><img src="https://img.shields.io/github/actions/workflow/status/arumes31/vulfixx/go-licenses.yml?branch=main&label=Licenses&style=for-the-badge&logo=github" alt="License Check Status"></a>
  <img src="https://img.shields.io/badge/Go-1.27.4-00ADD8?style=for-the-badge&logo=go" alt="Go Version">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/arumes31/vulfixx?style=for-the-badge" alt="License"></a>
</p>

# Vulfixx

Vulfixx is a self-hosted CVE tracker written in Go. It syncs new vulnerabilities from the NIST NVD, enriches them with CISA KEV, EPSS, OSV, GreyNoise, vendor advisories and community signals, maps them to your assets, and sends only the alerts that match your filters.

```text
severity > 8 && epss > 0.1        # alert on critical CVEs that are likely to be exploited
cisa = true || buzz > 5           # or on anything in CISA KEV / with public PoCs on GitHub
```

## Quick Start

You need [Docker](https://www.docker.com/get-started) with [Docker Compose](https://docs.docker.com/compose/install/).

```bash
git clone https://github.com/arumes31/vulfixx.git
cd vulfixx
cp .env.example .env   # then edit .env, see below
docker compose up --build
```

Docker Compose reads `.env` and refuses to start until these variables are set, in every `APP_ENV`:

- `DB_PASSWORD`: the PostgreSQL password.
- `ENCRYPTION_KEY`: a random 32-byte key for data encryption.
- `SESSION_KEY`: a secure random string for session signing.
- `CSRF_KEY`: a secure random string for CSRF protection (exactly 32 bytes).
- `WEBHOOK_SECRET`: a secure random string for signing outgoing webhooks.
- `SMTP_PASS` (with `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`): your external SMTP server.
- `ADMIN_PASSWORD`, `ADMIN_TOTP_SECRET` (with `ADMIN_EMAIL`): the seeded administrator. Replace the example values.

Prefer the pre-built image from the GitHub Container Registry?

```bash
docker compose -f docker-compose.ghcr.yml up
```

The application is then available at `http://localhost:8080`. All options are listed under [Configuration](#configuration).

## How It Works

```mermaid
flowchart LR
  subgraph Sources
    NVD[NIST NVD]
    KEV[CISA KEV]
    EPSS[FIRST EPSS]
    INTEL[OSV · GreyNoise · GitHub PoCs<br/>vendor RSS · threat intel feeds]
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

## Features

### Threat intelligence
- **NVD sync** with batch processing (200 CVEs per run) and automated 30-day refresh cycles for existing records.
- **CISA KEV** synchronization, including the `knownRansomwareCampaignUse` flag, plus a public OSINT threat-intel feed (with a curated fallback baseline) that maps ransomware campaigns and threat actors to CVEs.
- **EPSS** exploit-prediction scores, **OSV** data and **GreyNoise** activity with stale-data detection.
- **Vendor advisories** from CISA, Microsoft, Cisco, Red Hat, Ubuntu and more (RSS 1.0, 2.0 and Atom), stored only when they match a known CVE.
- **Community signals**: Hacker News and Reddit discussions with a social heat score, and a GitHub "Buzz" meter for public PoCs.
- **CPE-based vendor and product detection** with categories (application, OS, hardware), multi-product JSONB storage backed by a GIN index, and vendor-name normalization (`microsoft_corp` → `Microsoft`).
- **CWE classification** with server-side name mapping for entries missing NVD metadata, and duplicate detection across sources.
- **Optional LLM extraction** of vendor, product and affected versions when NVD metadata is missing (see [LLM Intelligence](#-llm-intelligence-optional)).

### Prioritization and alerting
- **Boolean alert filters** over `severity`/`cvss`, `epss`, `buzz`, `cisa` and case-insensitive `regex:` terms, combined with `&&` and `||`. Filters see the stored EPSS and KEV values, and a CVE that CISA added to KEV within the last 30 days is re-checked on the next sync, so `cisa = true` monitors fire for it (users already alerted about that CVE are not alerted twice).
- **Keywords** can list several products separated by commas; alerts, dashboard, CSV export and RSS all match each one.
- **Asset-linked monitoring** that maps CVEs to your infrastructure via keywords, with P0–P3 priorities.
- **Alert routing** to different channels by severity or risk profile.
- **Smart batching**: a Redis-backed buffer groups alerts into hourly or daily digests (clock-aligned, UTC), sent by scheduled asynq tasks to every email, webhook, Slack and Teams channel the monitor has enabled (browser push is not used for digests), and kept across restarts.
- **Actionable emails** with Acknowledge and Mute links, OSINT links, vendor advisories and risk gauges.
- **Webhooks** with SSRF/DNS protection, and token-authenticated personal **RSS feeds**.
- **Tiered quotas** for subscriptions and assets per user and team.

### Analyst workspace
- High-density dashboard with interactive column sorting, multi-variable filtering, risk distribution and top-15 CWE charts, and a compact mode for large lists.
- Live activity stream (Server-Sent Events over Redis Pub/Sub) and a full audit log of status changes and acknowledgments.
- Teams, guided onboarding tours and skeleton loading states.
- Public threat-intelligence pages with Schema.org JSON-LD, Open Graph tags, `sitemap.xml` and `robots.txt` for the top 1000 threats.

### Operations
- Self-healing health checks for the sync workers, Sentry error tracking and CI performance benchmarks.
- Dependabot updates for Go and npm.

## 🤖 LLM Intelligence (Optional)

Vulfixx can use Large Language Models to fill in vendor, product and version data when official NVD metadata is missing or incomplete. This is especially useful for older CVEs or non-standard reports. `LLM_PROVIDER` accepts a comma-separated fallback chain, for example `gemini,mistral`.

### Local LLM Setup (Recommended)
By default, Vulfixx uses **Ollama** for private, local, and free CPU-based extraction.
1. Start the services: `docker compose up -d`.
2. On first start, the `ollama` container pulls `qwen2.5:3b` and builds the tuned extraction model from it. The model keeps the name `phi3-vulfixx` (the default `LLM_MODEL`) for configuration compatibility. Follow progress with `docker compose logs -f ollama`.
3. The worker then automatically uses the local model for any CVE missing vendor/product data.

### Cloud LLM Setup
If you prefer higher accuracy and speed, use **Google Gemini** or **Mistral**:
1. Obtain an API key from Google AI Studio or Mistral.
2. Set `LLM_PROVIDER=gemini` and `GEMINI_API_KEY=your_key` (or `LLM_PROVIDER=mistral` and `MISTRAL_API_KEY=your_key`) in your environment.

### OpenAI Compatible API Setup
You can also use custom/local endpoints compatible with the OpenAI Chat Completions API (such as local LLM proxies or custom workspaces):
1. Configure `LLM_PROVIDER=openai` in your environment.
2. Set `OPENAI_ENDPOINT` (required, no default; e.g. `https://your-openai-compatible-host/v1`), `OPENAI_MODEL` (e.g. `kilo-auto/free`), and `OPENAI_API_KEY` (optional).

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
| `ENCRYPTION_KEY` | Data encryption key (32 bytes, required by Compose) | `(empty)` |
| `WEBHOOK_SECRET` | HMAC key for signing outgoing webhooks (`X-Vulfixx-Signature`, required by Compose) | `(empty)` |
| `SECURE_COOKIE` | Enable secure cookie flag (for HTTPS) | `true` |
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

### Ollama Server Tuning (Ollama container only)

| Variable | Description | Default |
|----------|-------------|---------|
| `OLLAMA_KEEP_ALIVE` | How long the model stays in RAM (e.g., `24h`) | `24h` |
| `OLLAMA_LOAD_TIMEOUT` | Max time allowed for model loading/ops | `600s` |
| `OLLAMA_NUM_PARALLEL` | Concurrent request slots | `4` |
| `OLLAMA_MAX_LOADED_MODELS` | Max models kept in memory | `1` |
| `OLLAMA_DEBUG` | Enable verbose Ollama server logs | `1` |

> **Security Warning:** The default seed values for `ADMIN_EMAIL`, `ADMIN_PASSWORD`, and `ADMIN_TOTP_SECRET` are insecure and must be changed before deploying to production. Please generate a strong password and a unique base32 TOTP secret. It is highly recommended to rotate the seeded admin credentials and remove defaults from any production configuration.

## 🏗️ Architecture
The application follows a modular architecture designed to prevent monolithic files and improve domain separation.

<details>
<summary><b>Key files by layer</b></summary>

### Web Layer (`internal/web`)
- **`base.go`**: Core middlewares (Auth, Admin, Proxy, Security), template rendering, and global stats caching.
- **`auth_handlers.go`**: User identity, registration, and email verification.
- **`dashboard_handlers.go`**: CVE monitoring, interactive sorting, status updates, and notes management.
- **`subscription_handlers.go`**: Keyword subscriptions, RSS feeds, and alert actions.
- **`asset_handlers.go`**: IT Asset inventory and keyword mapping.
- **`activity_handlers.go`**: Audit logging and JSON activity exports.
- **`alert_handlers.go`**: Chronological notification history.
- **`admin_handlers.go`**: Administrative user management.

### Worker Layer (`internal/worker`)
- **`alert_worker.go`**: Subscription matching and multi-variable filtering for CVE alerts.
- **`alert_buffer.go`**: Redis-backed digest buffers per user and aggregation mode, flushed by scheduled asynq tasks. A flush moves its batch to an in-flight key until delivery outcomes are recorded, and only failed channel deliveries are retried.
- **`notifier.go`**: Multi-channel dispatcher (Email, Webhooks) with SSRF/DNS protection.
- **`email_worker.go`**: Verification and email-change message rendering and SMTP delivery.
- **`sync_nvd.go`**: NVD CVE data synchronization with incremental backoff.
- **`sync_github.go`**: GitHub Social Buzz and PoC discovery tracking.
- **`sync_cisa.go`**: Automated CISA KEV catalog synchronization with high-visibility extraction of ransomware campaign flags (`cisa_ransomware`).
- **`sync_threat_intel.go`**: Automated synchronization of public OSINT threat intelligence feeds mapping active Ransomware Campaigns and targeting Threat Actors to CVE records, supported by curated baseline fallback data.
- **`sync_advisory_rss.go`**: Generalized multi-format synchronization (RSS 1.0, 2.0, and Atom) for official bulletins from CISA, Microsoft, AWS, VMware, Oracle, GitHub, CERT-EU, FortiGuard, Cisco, Red Hat, Ubuntu, and ZDI. Implements a **"matched-only" policy** via `processAdvisoryFeed` (must contain valid CVE-ID) and `integrateAdvisoryCVE` (only syncs if the CVE already exists in the database) to prevent data bloat.
- **`sync_epss.go`**: Probability-based risk scoring (FIRST EPSS).
- **`cron_worker.go`**: Intelligence enrichment loop: fills missing vendor/product data every 24 hours (every 4 hours while more than 5,000 CVEs lack it) and handles on-demand enrichment requests.

</details>

## ⚡ Core System Hardening & Performance

Vulfixx is hardened with enterprise-grade system improvements designed for high-availability, performance, and transactional safety:
- **Redis-Backed Session Store**: Migrated from client-side cookie stores to server-side Redis session storage using `github.com/rbcervilla/redisstore/v9`, enabling instant session revocation and enhanced security. Retains an automatic, secure encrypted `CookieStore` fallback for local or test environments without a running Redis instance.
- **Standardized Structured Logging (`log/slog`)**: Global transition to standard library structured logging (`log/slog`) with context support. Configured to output clean, high-performance JSON logs in production for ingestion by log collectors, and a human-readable structured output in development environments.
- **Database Connection Pool Optimization (`pgxpool`)**: Configured customized connection pool limits explicitly (`MaxConns = 25`, `MinConns = 5`, `MaxConnLifetime = 30m`, `MaxConnIdleTime = 15m`) to guarantee ready warmed connections and prevent database connection starvation.
- **Worker Graceful Shutdown & Atomic Sync Transactions**: Enhanced background synchronization processes (NVD, CISA KEV, RSS Advisory feeds) to run in atomic Postgres database transactions (`pgx.Tx`), ensuring incomplete sync operations are safely rolled back on failure or worker shutdown. All sync loops validate active context cancellation (`ctx.Done()`) at iteration boundaries for clean graceful exits.
- **Decoupled Task Queue Architecture (Asynq)**: Shifts heavy background tasks (alert evaluations, verification emails, and email changes) off the HTTP flow using `github.com/hibiken/asynq` with automated exponential backoff retries.
- **High-Performance Routing Layer (Chi)**: Replaced Gorilla Mux with modern standard-compliant `github.com/go-chi/chi/v5` featuring sub-routing, timeout propagation, and custom rate-limiting middleware.
- **Real-time Activity Stream (SSE)**: Streams live audit log activities directly to the dashboard utilizing Server-Sent Events (SSE) backed by Redis Pub/Sub.
- **Optimistic Locking & Concurrency Control**: Uses version columns on target entities to prevent conflicting updates during manual analyst modifications.
- **Exclusively Argon2id Password Hashing**: Fully eliminated legacy Bcrypt support in favor of the more modern, computationally intensive Argon2id algorithm, hardened with pre-computed timing-safe dummy verification to completely neutralize side-channel user enumeration attempts.

## Development

For local development you need [Go 1.27.4](https://go.dev/dl/), Node.js for the Tailwind CSS build (`npm run build`), and optionally [act](https://github.com/nektos/act) to run the GitHub Actions pipeline locally.

### Dependency override

`package.json` pins Tailwind CLI's `@parcel/watcher` dependency to 2.6.0. This
compatible parent update removes micromatch/braces, including the unpatched
GHSA-vfj7-8cjw-p6xm. Remove the override once Tailwind CLI selects a safe watcher
release itself; verify both CSS builds and watch-mode rebuilds when changing it.

### Running Tests

To run the Go test suite:
```bash
go test ./...
```

To run tests with the race detector enabled (requires CGO and a C compiler like GCC):
```powershell
# On Windows, install WinLibs MinGW via winget if not present:
# winget install BrechtSanders.WinLibs.POSIX.UCRT

# Then run with CGO enabled (adjust gcc path as needed):
$env:CGO_ENABLED="1"
go test -race ./...
```

To run the dashboard handler benchmark:
```bash
./test_perf.sh
```

### CI/CD Pipeline

This project uses a modern GitHub Actions pipeline (`.github/workflows/docker-build.yml`) for continuous integration:
- **Environment**: All CI jobs run in a **Go 1.27.4** containerized environment.
- **Unit Testing**: Automated Go tests to ensure logic correctness.
- **Linting**: Strict code quality checks with `golangci-lint` (v2.x).
- **Security Scanning**:
  - **Gosec**: Static Analysis (SAST) with `gosec`.
  - **Govul**: Vulnerability scanning with `govulncheck`.
  - **Godep**: Dependency security scanning with `osv-scanner`.
- **Styling**: Modernized CSS pipeline with **Tailwind CSS v4** for high-performance, zero-runtime styling.
- **Container Publishing**: Images are automatically built and pushed to **GitHub Container Registry (GHCR)**.

To run the entire CI pipeline locally using `act`:
```bash
act
```
Or run specific jobs:
```bash
act -j test
act -j lint
```

## 🗄️ Database Migrations (Goose)

Vulfixx integrates **Goose** (the Go-native database migration framework) for robust, versioned database schema alterations and automated upgrades.

### Key Features
- **Dynamic Connection Strings**: Credentials and connection options (`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `DB_SSLMODE`) are dynamically gathered from the environment at startup to construct secure PostgreSQL connection strings.
- **Embedded Migrations**: All SQL migrations are compiled directly into the Go binary using `//go:embed` and executed programmatically on application startup.
- **Zero-Dependency Execution**: No external python interpreter, pip dependencies, or site-packages are required. The migrations run instantly with microsecond latencies.

### CLI Usage (Optional)
If you install the `goose` CLI tool, you can inspect or manage migrations manually:
```bash
# To check the status of migrations
goose -dir internal/db/sql/migrations postgres "host=localhost user=youruser dbname=yourdb sslmode=disable" status

# To manually apply migrations
goose -dir internal/db/sql/migrations postgres "host=localhost user=youruser dbname=yourdb sslmode=disable" up
```

## 🛡️ Security Hardening & Audit

The codebase has undergone a comprehensive security audit (April 2026) using automated static analysis (`gosec`), dependency scanning (`govulncheck`), and manual penetration testing of the public surface.

### Recent Remediation Actions
- **Route Token Leak Protection**: Removed sensitive tokens from URL path parameters in favor of query-based extraction, preventing token leakage in web server access logs and browser histories.
- **Nil-Pointer Safety in RenderTemplate**: Implemented dynamic reflection checks on templates using `v.IsNil()` to completely eliminate runtime nil pointer panics on pointer rendering paths.
- **Redis Client Safety**: Hardened the dashboard handlers with safety checks to gracefully handle uninitialized Redis caches, falling back cleanly to direct database queries.
- **JSON Marshaling Error Mitigation**: Ensured all OSV synchronization routines log and gracefully handle JSON serialization errors, avoiding silent database corruption or data loss.
- **XSS Mitigation (CSP Nonces)**: Implemented unique per-request cryptographic nonces for all inline scripts.
- **Structured Data Protection**: Hardened JSON-LD generation with backend marshaling and `template.HTML` escaping.
- **Public Surface Abuse Prevention**: Integrated `RateLimitMiddleware` on all public SEO routes and implemented strict pagination depth validation.
- **SSRF Mitigation**: Implemented strict URL validation and scheme checks in all worker synchronization tasks.
- **SMTP Injection Protection**: Centralized email sanitization (`sanitizeEmail`) with CR/LF stripping and proper RFC parsing.
- **Session Security**: Enforced `SameSite=Lax` cookie policy and made `sslmode` configurable for secure production database connections.
- **SQL Injection Prevention**: 100% migration to parameterized queries via `pgx/v5` for all search and filter logic.

### Automated Checks & CI Performance
The CI pipeline automatically runs:
- `golangci-lint`: Linting with cached build and tool binaries.
- `gosec`: Vulnerability scanning and static security analysis with binary caching.
- `go test`: Unit and integration test suite with the race detector; web tests reuse parsed templates and one in-memory Redis.
- `govulncheck` & `osv-scanner`: Dependency vulnerability scans with cached tool binaries.
- `Docker Build & Push`: Runs after all checks pass and scans the image with Trivy.

To run checks locally before pushing:
```bash
./scripts/pre-push.sh
```

## License

This project is licensed under the [MIT License](LICENSE).
