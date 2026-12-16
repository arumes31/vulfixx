# Rust port: unit map

Order from `rust-anything analyze --whole-app`. State: todo, porting, gate, done.

| Wave | Unit | Lines | Crate | State | Notes |
| ---: | --- | ---: | --- | --- | --- |
| 0 | internal/security | 172 | rust/security-rs | done | Encrypt kept out of diff (random nonce), round-trip tested |
| 0 | internal/models | 674 | rust/models-rs | done | CVE methods via internal/models/port_shim.go (delete at lift), recorded on 280 real CVEs; DB types (Scan/Value, User, Team...) move with internal/db |
| 0 | cmd/healthcheck | 49 | | todo | |
| 1 | internal/config | 263 | | todo | |
| 1 | internal/db | 453 | | todo | goose-compatible migrations |
| 1 | cmd/fetch_cves | 226 | | todo | |
| 2 | internal/auth | 427 | | todo | argon2 + TOTP compatible |
| 2 | internal/llm | 620 | | todo | |
| 3 | internal/worker | 6250 | | todo | split into sub-units; apalis (D2) |
| 4 | internal/web | 6286 | | todo | axum + Askama (D4) + tower-sessions (D3) |
| 5 | cmd/cve-tracker | 144 | | todo | then app front-door / wire / lift |
