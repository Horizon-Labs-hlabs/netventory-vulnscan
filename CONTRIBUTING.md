# Contributing to netventory-vulnscan

Thanks for taking the time to contribute! Bug reports, documentation fixes and pull requests are welcome.

## Before you start

- **Security issues** must not be reported publicly – see [SECURITY.md](SECURITY.md). Issues in Nuclei itself or in a
  template belong to ProjectDiscovery.
- Problems with the web UI or the server side of agents belong to the
  [Netventory repository](https://github.com/Horizon-Labs-hlabs/netventory/issues).
- This scanner is deliberately locked down. Changes that loosen a control (more template protocols, template downloads,
  out-of-band tests, fewer seccomp rules, a wider `NV_SCAN_ALLOW`) need an issue and a good reason first.
- Be kind – this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

```sh
go vet ./... && go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
docker run --rm -v "$PWD":/src -w /src golangci/golangci-lint:latest golangci-lint run ./...
docker build -t netventory-vulnscan:dev .   # selects templates, runs tests and the self-test
```

### Project layout

| Path | Content |
|---|---|
| `cmd/netventory-vulnscan` | entry point and commands (`run`, `selftest`, `scan`, `healthcheck`, `version`) |
| `internal/runner` | register/poll loop, scan scheduling, scan window |
| `internal/client`, `internal/protocol` | HTTPS client and wire types of the agent API (`/api/agent/v1`) |
| `internal/scan` | Nuclei as a library: lockdown options, template selection, log bridge |
| `internal/guard` | the local scan boundary `NV_SCAN_ALLOW` |
| `internal/sandbox` | in-process seccomp filter |
| `internal/config`, `internal/health` | environment parsing, healthcheck |
| `third_party/openpgp` | stub replacing the deprecated `golang.org/x/crypto/openpgp` |

## Guidelines

- **Every control has a test.** Changes to `guard`, `sandbox` or the lockdown in `scan` need tests that show the control
  still holds.
- **No template download, no telemetry.** Templates only change through the pinned release in the `Dockerfile`; the
  `templates` workflow proposes updates.
- **Dependencies:** prefer the Go standard library. New dependencies need a good reason (maintenance, security record,
  transitive footprint).
- **Style:** `gofmt`, `go vet` and `golangci-lint` must pass. Keep functions small and comments about the *why*.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change with tests and documentation (README, CHANGELOG) where relevant.
3. Make sure `go test -race ./...`, the lint and `docker build .` pass.
4. Open a pull request describing **what** changed and **why**; link the related issue.

By contributing you agree that your contribution is licensed under the [AGPL-3.0](LICENSE).
