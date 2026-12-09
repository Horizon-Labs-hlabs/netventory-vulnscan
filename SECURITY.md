# Security Policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Security" → "Report a vulnerability") for this repository.

Please include affected version, impact and steps to reproduce. You will get an initial answer
within 3 working days.

Vulnerabilities in Nuclei itself or in a template belong to ProjectDiscovery
(<https://github.com/projectdiscovery/nuclei/security>). Tell us as well if they affect this scanner.

## Supported versions

Only the latest release receives security fixes. Target: patch release **within 72 h** of a confirmed
critical vulnerability in the scanner, Nuclei or one of the dependencies.

## Design

See [README → Security model](README.md#security-model) for the threat model. In short:

- Pull only: outgoing HTTPS to Netventory and outgoing TCP to the scan targets; no listening port.
- Local, mandatory scan boundary `NV_SCAN_ALLOW`, enforced on every connection (after DNS and on
  redirects). Netventory cannot widen it. `NV_SCAN_MAX_RATE` and `NV_SCAN_WINDOW` are local as well.
- Name resolution during scans goes only to the resolvers in the container's `/etc/resolv.conf`. Nuclei's
  default public resolvers (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4) are never used; the self-test checks it.
- Templates are fixed at build time (pinned release, SHA-256 verified, signed CVE templates only,
  HTTP/TCP/TLS only); no template download, no code/JavaScript/headless/file/workflow templates, no
  Interactsh, no update check or telemetry. The loaded template count is baked into the binary and checked
  at every start.
- In-process seccomp filter: no `execve`, `ptrace`, namespaces, `mount`, `bpf`, `io_uring`, `keyctl` and
  more. The start fails if it cannot be installed.
- TLS 1.2+ to Netventory, optional private CA, redirects never followed, token kept in memory and
  never logged.
- Container: distroless static (no shell, no package manager), non-root (65532), read-only root,
  `cap_drop: [ALL]`, `no-new-privileges`, `noexec` tmpfs.

## What we do to stay secure

- CI on every change: `go vet`, `go test -race`, `govulncheck` (source and binary mode) as a gate,
  golangci-lint (gosec), Trivy image scan (fails on HIGH/CRITICAL), offline self-test of the image.
- Daily `govulncheck` on `main`, weekly no-cache rebuild with Trivy, weekly pull request for the newest
  nuclei-templates release.
- Renovate: security updates immediately, everything else weekly; GitHub Actions and base images pinned
  by digest.
- Release images: SBOM (SPDX), SLSA provenance, keyless cosign signature.
