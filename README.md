<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="Netventory" width="320">
  </picture>
</p>

<h1 align="center">netventory-vulnscan</h1>

<p align="center"><b>Checks devices without a security agent for known CVEs and watches your attack surface.</b></p>

<p align="center">
  <a href="https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/releases"><img alt="Latest version" src="https://img.shields.io/github/v/tag/Horizon-Labs-hlabs/netventory-vulnscan?sort=semver&label=version"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <a href="https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/pkgs/container/netventory-vulnscan"><img alt="Container image on ghcr.io" src="https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white"></a>
  <img alt="Platforms: amd64 and arm64" src="https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-555">
</p>

<p align="center"><a href="https://hlabs.biz/netventory.html">Website</a> · <a href="https://github.com/Horizon-Labs-hlabs/netventory">Netventory</a> · <a href="https://github.com/Horizon-Labs-hlabs/netventory/blob/main/docs/agents.md">Agent documentation</a> · <a href="CHANGELOG.md">Changelog</a></p>

Hardened vulnerability scanner agent for [Netventory](https://github.com/Horizon-Labs-hlabs/netventory), the self-hosted
security observability tool.
It actively checks devices that have no Wazuh agent (switches, firewalls, NAS, printers, appliances) for
known CVEs and reports the findings to Netventory, where they appear next to the CVEs Wazuh reports. A CVE
reported by both is marked as confirmed.

It also scans the **attack surface** you mark in Netventory: open ports, software and versions, headers, certificates
and vulnerabilities of your addresses, names and subnets.

The engine is [Nuclei](https://github.com/projectdiscovery/nuclei) (v3, embedded as a Go library) in a
locked-down build: only **signed CVE templates** for HTTP, TCP and TLS, baked into the image at build time.
Like `netventory-agent` it only makes outgoing connections and is configured centrally in Netventory.

Multi-arch image (`linux/amd64`, `linux/arm64`): `ghcr.io/horizon-labs-hlabs/netventory-vulnscan`

## Quick start

1. In Netventory, create an agent under **Data sources → Agents** and copy its token (`nva_…`).
2. Start the scanner. **`NV_SCAN_ALLOW`** sets which networks it may scan at all. Only the operator sets this
   boundary; Netventory cannot change it.

```bash
docker run -d --name netventory-vulnscan --restart unless-stopped \
  --read-only --tmpfs /tmp:size=64m,noexec,nosuid,nodev \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --pids-limit 256 --memory 512m \
  -e NV_URL=https://netventory.example.com \
  -e NV_TOKEN=nva_xxxxxxxxxxxxxxxxxxxx \
  -e NV_SCAN_ALLOW=192.168.10.0/24 \
  ghcr.io/horizon-labs-hlabs/netventory-vulnscan:latest
```

   Or with Compose: [`docker-compose.example.yml`](docker-compose.example.yml).

3. In Netventory, add a data source of type **Vulnerability scan (agent)**, assign the scanner and choose the scope.
   Netventory schedules a full scan of the assets in scope (at most once a day, weekly by default) and, unless you turn
   it off, a partial scan as soon as a new asset or a new IP address appears in the scope.

   For the attack surface, add a source of type **Attack surface (agent)** and mark the targets under *Attack Surface
   Management*. To see what an attacker sees, run a scanner on a server outside your network.

## Configuration (environment)

| Variable | Meaning |
|---|---|
| `NV_URL` | Netventory base URL (required) |
| `NV_TOKEN` | Agent token `nva_…` (required) |
| `NV_SCAN_ALLOW` | Required. Comma-separated CIDRs or IPs, e.g. `192.168.10.0/24,10.20.0.0/16`. Targets outside are refused, also after DNS resolution and on redirects. At most 256 entries, no larger than /8 (IPv4) or /32 (IPv6). |
| `NV_SCAN_MAX_RATE` | Upper limit in requests per second (default 50, max 500). Netventory can ask for less, never more. |
| `NV_SCAN_WINDOW` | Optional window, e.g. `22:00-06:00`. Scans only run inside it; time zone via `TZ`. |
| `NV_CA_FILE` | PEM file of a private CA for Netventory |
| `NV_INSECURE_TLS` | `true` disables certificate verification (not recommended, logged as a warning) |
| `NV_LOG_LEVEL` | `debug`, `info` (default), `warn`, `error` |
| `NV_NAME` | Display name in Netventory (default: host name) |

## What is scanned

- Only templates from `http/cves` and `network/cves` of the pinned
  [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) release that carry a CVE ID and are signed
  by ProjectDiscovery.
- Excluded: templates using `code`, `javascript`, `headless`, `file`, `dns`, `websocket` or `whois`, workflows, `flow`
  scripts, fuzzing/DAST, out-of-band tests (Interactsh) and the tags `intrusive`, `dos`, `fuzz`, `bruteforce`, `oast`.
- Selectable in Netventory: minimum severity (default `medium`), template tags or template IDs from this set and the
  rate (up to `NV_SCAN_MAX_RATE`). Netventory accepts tags and IDs in lower case only, e.g. `cve-2024-3400` or `apache`.
- New templates only arrive with a new, signed image (patch release).

### Attack surface scans

- Targets are the addresses, names and subnets an admin marked in Netventory. The scanner never discovers others.
- About 150 common TCP ports, or a list of up to 1024. Ports are opened with a normal TCP connection.
- For each open port: greeting banner, TLS versions and certificate, two HTTP requests (to tell values that change every
  time from fixed ones) and software detection from the answers. Cookie values are not collected.
- A name is resolved locally, then scanned with its own SNI and `Host` header. Redirects are recorded, not followed.
- The templates above run against all open ports once a week (adjustable) and against new ports right away.

The scan is not passive: templates send real requests that probe for the vulnerability. Agree on the networks, the time
window and the rate with whoever runs the devices and the IDS before the first scan.

A test scan without Netventory:

```bash
docker run --rm --read-only --tmpfs /tmp:size=64m,noexec,nosuid,nodev --cap-drop ALL \
  -e NV_SCAN_ALLOW=192.168.10.0/24 ghcr.io/horizon-labs-hlabs/netventory-vulnscan:latest \
  scan 192.168.10.20
```

With `scan --asm`, the arguments can be addresses, names or subnets. It runs an attack surface scan and prints one JSON
line per host and finding. `NV_SCAN_PORTS`, `NV_SCAN_SEVERITY` and `NV_SCAN_TEMPLATES` set its options.

## Implausible results

A real device matches a handful of CVE templates. If more than 50 different templates match one address:port in a run,
the service almost certainly answers every probe alike (catch-all pages, captive portals, honeypots, debug servers) and
the matches are false positives. The scanner then discards the findings of that address:port and reports one marker
finding instead (`NUCLEI-implausible-results`, severity *unknown*), so the asset shows in Netventory that its scan
could not be trusted. The log names the target (`implausible result … target=…`), and every `scan done` line lists the
targets with the most findings (`top_targets`). `scan` prints them too.

## Known limit

If a device redirects to an address outside `NV_SCAN_ALLOW`, the scanner blocks the connection. A vulnerability that
only shows after that redirect is not found.

---

## Security model

The scanner sends traffic to devices that may be hostile, and takes instructions from a server that could be
compromised. The design keeps it from being turned into a tool against anything else:

| Threat | Control |
|---|---|
| Compromised Netventory or stolen token points the scanner at other networks | `NV_SCAN_ALLOW` is local and mandatory. It is enforced by Nuclei's dialer on every connection after DNS resolution and on redirects, not only on the target list. Attack surface scans use their own dialer, which checks the address again when the socket connects. |
| Server pushes its own templates or code | Impossible: there is no template download. Templates are baked into the image, signed, read-only; the server can only choose among them by tag, CVE id and severity. |
| Template executes code, reads files or exfiltrates data | Code, JavaScript, headless, file, workflow and flow templates are excluded at build time **and** by the engine options; only signed templates load; Interactsh (out-of-band callbacks) is off; local file access and environment variables are disabled. |
| Templates tampered with in the image | The number of templates the engine loads is baked into the binary at build time. Nuclei skips templates with a broken signature, so any difference stops the scanner at start. |
| A parser bug is exploited by a scan response | In-process seccomp filter (installed before any scan, applies to all threads): no `execve`, `ptrace`, `mount`, `unshare`/`setns`, `bpf`, `io_uring`, `keyctl`, `perf_event_open`, kernel modules and more. An attacker cannot start a process. On top: distroless static image (no shell), user 65532, read-only root, `cap_drop: ALL`, `no-new-privileges`, `noexec` tmpfs. |
| Phone-home and telemetry | Update checks, PDCP upload and template downloads are off. The scanner also disables Go's default resolver and HTTP client, which stops the Nuclei SDK's built-in version check. Host names met during a scan (redirects, TLS names) are resolved only through the container's own resolver from `/etc/resolv.conf`, never through the public resolvers Nuclei uses by default (1.1.1.1, 8.8.8.8); the self-test refuses to scan otherwise. Verified by packet capture, also against a target that redirects to an external host name: no traffic other than to Netventory, the targets and the local resolver. |
| Too much load on fragile devices | `NV_SCAN_MAX_RATE` hard cap, optional `NV_SCAN_WINDOW`, one scan at a time, no intrusive/DoS/brute-force templates. |
| Vulnerable dependencies | CI gates on `govulncheck` (source and binary mode) and Trivy; daily `govulncheck` on `main`; Renovate with immediate security updates. The deprecated `golang.org/x/crypto/openpgp` (only used by Nuclei's self-update path) is replaced by a stub that always fails. |

### Verify and pin

Each release image carries an SBOM, SLSA provenance and a keyless cosign signature:

```bash
cosign verify ghcr.io/horizon-labs-hlabs/netventory-vulnscan:<version> \
  --certificate-identity-regexp 'https://github.com/Horizon-Labs-hlabs/netventory-vulnscan/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Use the digest from the release notes in production: `image: ghcr.io/horizon-labs-hlabs/netventory-vulnscan@sha256:…`.

---

## Development

```bash
go test ./...
go build ./cmd/netventory-vulnscan
docker build -t netventory-vulnscan:dev .   # selects templates, runs tests and the self-test
docker run --rm --network none --read-only --tmpfs /tmp:size=64m netventory-vulnscan:dev selftest
```

Commands: `run` (default), `selftest`, `scan <ip>…`, `scan --asm <ip|name|cidr>…`, `healthcheck`, `version`.

Template updates: the `templates` workflow opens a pull request with the newest nuclei-templates release
and its tarball checksum every week. Pull requests opened by that workflow do not start CI on their own:
close and reopen the pull request (or push to it) before merging, then tag a patch release.

## License

[AGPL-3.0](LICENSE). Nuclei and nuclei-templates are MIT-licensed by ProjectDiscovery, see [NOTICE](NOTICE). Made by
[Horizon Labs](https://hlabs.biz). Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Please report
security issues privately, see [SECURITY.md](SECURITY.md).
