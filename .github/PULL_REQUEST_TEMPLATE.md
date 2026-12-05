## What and why

<!-- What does this change and which problem does it solve? Link the issue: Closes #… -->

## How was it tested?

<!-- Tests added/updated, self-test, manual scan against a lab target. -->

## Checklist

- [ ] `go vet ./...`, `go test -race ./...`, `golangci-lint` and `docker build .` pass
- [ ] Tests added or updated for changed logic
- [ ] No security control loosened (scan boundary, template lockdown, seccomp, container hardening) – or explained above
- [ ] Protocol changes are matched in Netventory (if any)
- [ ] README / CHANGELOG updated where relevant
