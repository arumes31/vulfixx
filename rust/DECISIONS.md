# Rust port: decisions

Settled with the owner on 2026-12-16. Each one is binding for every unit.

## D1 Delivery
All work lands on the long-lived `rust-port` branch and is merged to `main` once,
after `rust-anything app lift` passes. The Go app stays in production until then.

## D2 Background jobs
Asynq has no Rust client. The Rust app uses its own Redis-backed queue (apalis).
At cutover the Go worker drains its Asynq queues before the Rust binary starts;
the two queues are never shared.

## D3 Sessions
The Rust app uses its own session store (tower-sessions on Redis). Every user
logs in once after cutover. Passwords (argon2 hashes), TOTP secrets, sealed
secrets and all data stay valid: those formats must be kept byte-compatible.

## D4 Templates
HTML templates are ported to Askama (compiled into the binary, type-checked).
Pages are checked against the Go output with `app record` / `app replay`.

## Compatibility that is not negotiable
- Database schema and goose migration history (`goose_db_version`): the Rust app
  reads and migrates the same Postgres database.
- `security.SealSecret` format (`enc:v1:` + base64 AES-256-GCM, key = SHA-256 of
  `ENCRYPTION_KEY`) and the argon2 password hash format.
- Legacy webhook ciphertexts (HKDF of `SESSION_KEY`), until the Go worker's
  re-seal pass has run in production.
- Every environment variable in `.env.example` keeps its name and meaning.
