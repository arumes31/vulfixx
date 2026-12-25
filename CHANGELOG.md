# Changelog

Notable changes to Vulfixx. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases will follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

There is no tagged release yet. The `latest` image follows `main`.

## [Unreleased]

Changes since the end of November 2026.

### Added

- Images for `linux/arm64`, and the image tag `edge`.
- RSS feed URL in the account settings, with a button to regenerate it. ([#1138])
- Webhook, Slack and Teams addresses and the alert filter of a monitor can be edited; a blank address keeps the stored value. ([#1115])
- CVEs that CISA adds to KEV trigger alerts. ([#1115])
- `/favicon.ico`, and versioned URLs for static files so a new release never runs with old styles or scripts. ([#1147])
- Health checks for PostgreSQL and Redis in the Compose files. The app waits for both. ([#1135])
- Signed build provenance for the published images. The app image (`linux/amd64`) is scanned before anything is pushed.
- The Compose files can protect Redis with a password (`REDIS_PASSWORD`) and pin the image version (`VULFIXX_TAG`). Without these settings nothing changes.
- Team owners can replace the invite code and remove members. Removing a member also replaces the code.
- Contribution guide, code of conduct, issue forms and this changelog.

### Changed

- **Upgrade note:** the Compose files now pass on every setting documented in `.env.example`, except the fixed `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_NAME` and `REDIS_URL`. Lines in your `.env` that had no effect so far become active, for example `SECURE_COOKIE`, `NVD_API_KEY`, `SMTP_MAILFROM`, `DB_SSLMODE` and `ADMIN_FORCE_RESET`, and `APP_ENV` in `docker-compose.ghcr.yml`. Values from an `env_file:` in your own override file no longer apply to these settings; move them to `.env`. Check them before you update; the bundled PostgreSQL has no TLS, so `DB_SSLMODE` must stay `prefer` or `disable`.
- **Upgrade note:** the Compose files use PostgreSQL 18 and Redis 8. An existing `pgdata` volume is upgraded in place at the first start, so back it up first. ([#1135])
- **Upgrade note:** webhooks need a direct HTTPS address. Redirects are not followed. ([#1141])
- **Upgrade note:** the app refuses to start while a secret still has its value from `.env.example`. ([#1129])
- **Upgrade note:** `ENCRYPTION_KEY` now protects TOTP secrets and webhook URLs. Changing it makes them unreadable. ([#1129], [#1137])
- **Upgrade note:** everyone has to sign in once after the update. A session now ends 30 days after the login, and older sessions do not record when that was.
- **Upgrade note:** generic webhooks are signed with a key per user, which the settings page shows, and no longer with `WEBHOOK_SECRET` itself. If you check `X-Vulfixx-Signature`, enter the new key at the receiver.
- **Upgrade note:** without `ALLOWED_ORIGINS`, other sites get no CORS access. `http://localhost:8080` used to be allowed.
- Verification tokens, email change tokens, feed tokens and invite codes are no longer stored in plaintext in the database. Links, feed URLs and codes you already have keep working. If you go back to an older image, they stop working until you update again.
- Statements of web requests end after 30 seconds. They use their own pool, so the app opens up to 40 database connections instead of 25.
- The Content Security Policy no longer allows inline styles, and HSTS no longer includes subdomains.
- The Ollama container is in its own network and cannot reach PostgreSQL or Redis.
- The captcha is an image and no longer text in an SVG.
- Verification links ask for the password of the registration. If you no longer know it, register again.
- **Upgrade note:** team owners should create a new invite code once. Until now every member could see the code, so former members may still know it.
- Team invite codes are visible to owners only, and owners see the email addresses of their members. If a team has lost its last owner, its longest-standing member becomes the owner.
- Verification and email change links open a confirmation page. Only its button changes anything. ([#1129])
- Verification links expire after 7 days. ([#1137])
- Alerts above 50 per hour move to the daily digest and are no longer dropped. ([#1138])
- The Compose files no longer publish the PostgreSQL and Redis ports. ([#1129], [#1137])
- Digests survive restarts and go to every channel the monitor has enabled. ([#1115])

### Removed

- The unreachable gRPC server and the weekly summary mail. ([#1115])
- A threat intelligence feed from an unregistered GitHub namespace that anyone could have claimed. ([#1129])

### Fixed

- Filters with `epss`, `cisa` and `buzz` terms use the stored values. `regex:` patterns match case-insensitively. ([#1115])
- Failed alert deliveries are retried, and concurrent tasks no longer send duplicates. ([#1115])
- The NVD sync resumes after a restart and no longer skips records that failed to save. ([#1115], [#1136])
- GitHub and GreyNoise results are saved again. ([#1136])
- One faulty OSV record no longer discards a whole run. ([#1137])
- The mute link removes only the monitor that sent the alert. ([#1137])
- Status, note and asset changes work inside teams. ([#1138])
- Changing `SESSION_KEY` no longer breaks stored webhooks. ([#1137])
- The process ends when the web server cannot start, instead of running without it. ([#1137])
- Two missing indexes for the OSV and GreyNoise queues. ([#1146])

### Security

- A session that was revoked during a running request stays revoked.
- Alert filters whose `regex:` patterns compile to a very large program are refused. A stored filter above the limit no longer matches; save it again in a shorter form.
- Registrations and "resend verification" share a mail limit for each address: 3 per 30 minutes from one network, 10 in total.
- Buffered digests go to the current address of the account, not to the one it had when the alert was found.
- The client address is read correctly behind proxies that add their own `X-Forwarded-For` line, such as HAProxy.
- Webhooks to IPv6 addresses outside the global unicast range are refused.
- Request bodies are limited to 1 MiB.
- The access log no longer contains feed and email link tokens.
- Bounded memory use of `regex:` filters and size limits for JSON bodies. ([#1129])
- TOTP secrets are encrypted at rest, and setup codes cannot be replayed at login. ([#1129], [#1138])
- Rate limits for every application route and for password and TOTP checks in the settings. ([#1129])
- Failed logins from elsewhere no longer lock out a browser that has already passed the password step. ([#1138])
- Acknowledge and mute links use separate, single-use tokens that expire. ([#1141])
- CVE text is escaped in Slack and Teams messages. ([#1129])
- Go 1.27.5 with six standard library fixes. ([#1129])

[Unreleased]: https://github.com/arumes31/vulfixx/commits/main
[#1115]: https://github.com/arumes31/vulfixx/pull/1115
[#1129]: https://github.com/arumes31/vulfixx/pull/1129
[#1135]: https://github.com/arumes31/vulfixx/pull/1135
[#1136]: https://github.com/arumes31/vulfixx/pull/1136
[#1137]: https://github.com/arumes31/vulfixx/pull/1137
[#1138]: https://github.com/arumes31/vulfixx/pull/1138
[#1141]: https://github.com/arumes31/vulfixx/pull/1141
[#1146]: https://github.com/arumes31/vulfixx/pull/1146
[#1147]: https://github.com/arumes31/vulfixx/pull/1147
