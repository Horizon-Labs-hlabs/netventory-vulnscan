# Changelog

All notable changes to netventory-vulnscan are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The scanner talks to Netventory ≥ 0.7.0.

## [Unreleased]

### Changed
- Updated `wappalyzergo` 0.3.14 (newer technology fingerprints), `golang.org/x/sys` 0.51.0 and the CI tools.

### Security
- `github.com/gobwas/ws` 1.6.1 (GO-2026-7150). The scanner was not affected: the vulnerable package is not part of
  the binary.

## [0.2.0] – 2026-12-16

### Added
- **Attack surface scans** (source kind `agent_asm`, needs Netventory 0.12.0 or later). The
  scanner checks the addresses, names and subnets an admin marked in Netventory: open TCP ports, services, software and
  versions, HTTP headers, cookie names, banners, TLS versions, certificates and, with the built-in templates,
  vulnerabilities. Names are scanned with their own SNI and `Host` header. Results are uploaded in blocks, so a long
  scan shows results early.
- `NV_SCAN_ALLOW`, the rate limit, the scan window, local name resolution and the sandbox apply to these scans as well.
  Every address is checked again right before the connection is made, and redirects are recorded but not followed.
- `scan --asm <ip|name|cidr>…` runs such a scan without Netventory and prints JSON lines.
- The scanner tells Netventory its version's features and the contents of `NV_SCAN_ALLOW`, so the UI can show which
  targets lie outside. Older Netventory versions ignore both.

### Changed
- A requested full scan counts as the scheduled one. Before, the scheduled scan could follow directly after it.

### Fixed
- A redirect to an address outside `NV_SCAN_ALLOW` no longer ends the checks of that host. The connection is refused as
  before, but Nuclei counted the refusal as a permanent error of the host and skipped its remaining templates.

## [0.1.4] – 2026-12-13

### Security
- Built with Go 1.27.5, which fixes six denial-of-service and connection-pooling vulnerabilities in the standard
  library (GO-2026-7037, -7038, -7039, -7049, -7051, -7052).
- `golang.org/x/net` 0.64.0 (GO-2026-7051, GO-2026-7052).
- CI runs fixed versions of govulncheck and golangci-lint instead of `latest`.

## [0.1.3] – 2026-12-09

### Security
- Host names met during a scan (for example in a redirect from a target) were resolved through Nuclei's default
  public resolvers 1.1.1.1, 1.0.0.1, 8.8.8.8 and 8.8.4.4, past `NV_SCAN_ALLOW` and outside the local network. A
  hostile device could so make the scanner send internal or chosen names to Cloudflare and Google. The scanner now
  resolves only through the resolvers in the container's `/etc/resolv.conf` (none configured: no resolution), and
  the self-test refuses to scan if the engine would use a public resolver. Verified by packet capture against a
  target that redirects to an external name: 0.1.2 sent 72 DNS packets to public resolvers, now none.
- The seccomp sandbox counted a partly failed installation as success: with `TSYNC`, a thread that cannot be
  synchronised is reported through the return value, not `errno`. That case now stops the scanner. Every command
  that scans (`run`, `scan`, `selftest`) also checks that the sandbox is active before it starts.

## [0.1.2] – 2026-12-08

### Fixed
- Implausible results: when more than 50 different templates match one address:port in a run, its findings are
  discarded as false positives (a service that answers every probe alike) and replaced by one marker finding
  `NUCLEI-implausible-results` (severity *unknown*) naming the target and the number of matches. Before, such a
  target could report thousands of findings in one run and none in the next.

### Added
- The `scan done` log line lists the targets with the most findings (`top_targets`); discarded targets are logged as a
  warning and printed by `scan`.

## [0.1.1] – 2026-12-08

### Added
- `.dockerignore`: `.git`, docs and local build output stay out of the image build context.
- Community files: changelog, contributing guide, code of conduct, NOTICE with third-party licences, issue and pull
  request templates.

### Changed
- Renovate updates all ProjectDiscovery libraries together with Nuclei, which pins their versions.
- README is English-only, like the main repository. It now states the real scan schedule (set in Netventory: at most
  once a day, weekly by default) and that template IDs are entered in lower case.

### Fixed
- Full scans ran after every change of the source in Netventory instead of on its interval. Netventory changes the
  targets whenever an inventory adds or removes an address in scope, so in busy networks a weekly scan ran about once
  an hour. A running source is now updated in place: it keeps its schedule, the next scan uses the new targets and
  options, and a new interval counts from the last full scan. Queued partial scans are no longer dropped by a change.

## [0.1.0] – 2026-12-05

### Added
- First release: vulnerability scanner agent for Netventory, based on Nuclei v3 as an embedded Go library. Registers
  with the capability `vulnscan`, receives the known assets in scope (`scan_targets`) and reports findings per asset.
- Only signed CVE templates for HTTP, TCP and TLS from a pinned, checksum-verified nuclei-templates release, baked into
  the image; no template download, no code/JavaScript/headless/file/workflow templates, no out-of-band tests, no update
  check or telemetry.
- Local, mandatory scan boundary `NV_SCAN_ALLOW` (enforced on every connection, after DNS and on redirects), rate cap
  `NV_SCAN_MAX_RATE` and optional scan window `NV_SCAN_WINDOW`.
- In-process seccomp filter (no `execve`, `ptrace`, namespaces, `bpf`, `io_uring` and more); the scanner refuses to
  start without it.
- Nuclei's own log messages go into the structured log.
- Commands `run`, `selftest`, `scan <ip>…`, `healthcheck`, `version`.
- Hardened multi-arch image (`linux/amd64`, `linux/arm64`): distroless, non-root, read-only, no capabilities, SBOM,
  provenance and cosign signature.

[Unreleased]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/compare/v0.1.4...v0.2.0
[0.1.4]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/releases/tag/v0.1.0
