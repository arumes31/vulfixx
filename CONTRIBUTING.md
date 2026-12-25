# Contributing to Vulfixx

Thank you for helping. Bug reports, documentation fixes and code are all welcome.

- **Bug or idea:** use the [issue forms](https://github.com/arumes31/vulfixx/issues/new/choose).
- **Vulnerability:** do not open an issue. Follow [SECURITY.md](SECURITY.md).
- **Larger change:** open an issue first, so we agree on the direction before you write code.

Everybody who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Set up

You need Git and Docker. A local Go toolchain (version in [go.mod](go.mod)) is optional.

```sh
git clone https://github.com/<your-user>/vulfixx.git && cd vulfixx
git switch -c fix/short-description
```

To run the app, create the `.env` from the [quick start](README.md#quick-start), then build your checkout:

```sh
docker compose up -d --build app
```

## Check your change

Tests need no database: PostgreSQL and Redis are mocked. Only the startup test in `cmd/cve-tracker` needs both on `localhost` and is skipped otherwise. The two named volumes keep the Go caches between runs.

```sh
docker run --rm -v "$PWD:/src" -w /src -v vulfixx-go:/go -v vulfixx-gocache:/root/.cache \
  golang:1.27.5 go test ./...
```

Lint with the version that CI uses:

```sh
docker run --rm -v "$PWD:/src" -w /src -v vulfixx-go:/go -v vulfixx-gocache:/root/.cache -e GOFLAGS=-buildvcs=false \
  golang:1.27.5 sh -c 'go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 && golangci-lint run --timeout=10m'
```

With Go and golangci-lint installed locally, `./scripts/pre-push.sh` runs the linter and the short tests. To run it before every push:

```sh
ln -s ../../scripts/pre-push.sh .git/hooks/pre-push
```

If you change CSS classes in `templates/` or edit `input.css`, rebuild the stylesheet and commit it:

```sh
docker run --rm -v "$PWD:/src" -w /src node:24-alpine \
  sh -c 'npm ci && npx tailwindcss -i ./input.css -o ./static/css/main.css --minify'
```

Database changes go into a new numbered file in `internal/db/sql/migrations/`. Never edit a migration that is already on `main`.

## Open a pull request

1. Keep it to one topic and add a test for new behaviour.
2. Name it like the existing history: `fix(web): …`, `feat: …`, `docs: …`, `chore(deps): …`.
3. Add a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md) if users or operators notice the change.
4. Update the README or the [guide](guide/README.md) if a variable, a command or a feature changes.

CI runs the tests with the race detector, golangci-lint, gosec, govulncheck, osv-scanner, a dead-code check and a licence check, and it builds the image and scans it with Trivy. The [coding standards](guide/README.md#ref-coding-standards) and the [architecture](guide/README.md#ref-project-architecture) are in the guide.

By contributing you agree that your work is published under the [MIT license](LICENSE).
