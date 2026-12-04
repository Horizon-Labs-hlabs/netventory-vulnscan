# netventory-vulnscan

Hardened vulnerability scanner agent for [Netventory](https://github.com/Horizon-Labs-hlabs/netventory).
It actively checks devices that have no Wazuh agent (switches, firewalls, NAS, printers, appliances) for
known CVEs and reports the findings to Netventory, where they appear next to the CVEs Wazuh reports. A CVE
reported by both is marked as confirmed.

The engine is [Nuclei](https://github.com/projectdiscovery/nuclei) (v3, embedded as a Go library) in a
locked-down build: only **signed CVE templates** for HTTP, TCP and TLS, baked into the image at build time.
Like `netventory-agent` it only makes outgoing connections and is configured centrally in Netventory.

Multi-arch image (`linux/amd64`, `linux/arm64`): `ghcr.io/horizon-labs-hlabs/netventory-vulnscan`

[Deutsch](#deutsch) · [English](#english) · [Security model](#security-model)

---

## Deutsch

### Schnellstart

1. In Netventory unter **Datenquellen → Agents** einen Agent anlegen und das Token (`nva_…`) kopieren.
2. Scanner starten. **`NV_SCAN_ALLOW`** legt fest, welche Netze er überhaupt scannen darf. Diese Grenze
   setzt nur der Betreiber; Netventory kann sie nicht ändern.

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

Alternativ mit Compose: [`docker-compose.example.yml`](docker-compose.example.yml).

3. In Netventory eine Datenquelle vom Typ **Schwachstellen-Scan (Agent)** anlegen, dem Scanner zuweisen und
   den Scope wählen. Der Scanner prüft die Assets nach Zeitplan (mindestens alle 6 h, Standard 24 h) und
   zusätzlich, sobald ein neues Asset oder eine neue IP im Scope auftaucht.

### Konfiguration (Umgebungsvariablen)

| Variable | Bedeutung |
|---|---|
| `NV_URL` | Basis-URL von Netventory (Pflicht) |
| `NV_TOKEN` | Agent-Token `nva_…` (Pflicht) |
| `NV_SCAN_ALLOW` | Pflicht. CIDRs oder IPs, kommagetrennt, z. B. `192.168.10.0/24,10.20.0.0/16`. Ziele außerhalb werden abgelehnt, auch nach DNS-Auflösung und bei Redirects. Höchstens 256 Einträge, nicht größer als /8 (IPv4) bzw. /32 (IPv6). |
| `NV_SCAN_MAX_RATE` | Obergrenze in Requests pro Sekunde (Standard 50, maximal 500). Netventory kann weniger, nie mehr anfordern. |
| `NV_SCAN_WINDOW` | Optionales Zeitfenster, z. B. `22:00-06:00`. Scans laufen nur darin; Zeitzone über `TZ`. |
| `NV_CA_FILE` | PEM-Datei einer eigenen CA, wenn Netventory ein privates Zertifikat nutzt |
| `NV_INSECURE_TLS` | `true` schaltet die Zertifikatsprüfung ab (nicht empfohlen, wird als Warnung geloggt) |
| `NV_LOG_LEVEL` | `debug`, `info` (Standard), `warn`, `error` |
| `NV_NAME` | Anzeigename in Netventory (Standard: Hostname) |

### Was gescannt wird

- Nur Templates aus `http/cves` und `network/cves` des gepinnten
  [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)-Release, die eine CVE-ID tragen
  und von ProjectDiscovery signiert sind.
- Ausgeschlossen: Templates mit `code`, `javascript`, `headless`, `file`, `dns`, `websocket`, `whois`,
  Workflows, `flow`-Skripten, Fuzzing/DAST, Out-of-Band-Tests (Interactsh) und die Tags `intrusive`, `dos`,
  `fuzz`, `bruteforce`, `oast`.
- In Netventory wählbar: Mindest-Schweregrad (Standard `medium`), Template-Tags oder CVE-IDs aus dieser Menge
  und die Rate (bis `NV_SCAN_MAX_RATE`).
- Neue Templates kommen nur mit einem neuen, signierten Image (Patch-Release).

Einen Testscan ohne Netventory zeigt `scan`:

```bash
docker run --rm --read-only --tmpfs /tmp:size=64m,noexec,nosuid,nodev --cap-drop ALL \
  -e NV_SCAN_ALLOW=192.168.10.0/24 ghcr.io/horizon-labs-hlabs/netventory-vulnscan:latest \
  scan 192.168.10.20
```

### Bekannte Grenze

Leitet ein Gerät auf eine Adresse außerhalb von `NV_SCAN_ALLOW` um, blockiert der Scanner die Verbindung.
Nuclei wertet das als Fehler des Hosts und bricht weitere Prüfungen dieses Hosts ab. Der Scan des Hosts
bleibt dann unvollständig; das Log nennt den Grund (`denied address found for host`).

---

## English

### Quick start

1. In Netventory, create an agent under **Data sources → Agents** and copy its token (`nva_…`).
2. Start the scanner. **`NV_SCAN_ALLOW`** sets which networks it may scan at all. Only the operator sets
   this boundary; Netventory cannot change it. Use the `docker run` command above, or
   [`docker-compose.example.yml`](docker-compose.example.yml).
3. In Netventory, add a data source of type **Vulnerability scan (agent)**, assign the scanner and choose
   the scope. The scanner checks those assets on a schedule (at least every 6 h, default 24 h) and as soon
   as a new asset or IP appears in the scope.

### Configuration (environment)

| Variable | Meaning |
|---|---|
| `NV_URL` | Netventory base URL (required) |
| `NV_TOKEN` | Agent token `nva_…` (required) |
| `NV_SCAN_ALLOW` | Required. Comma-separated CIDRs or IPs. Targets outside are refused, also after DNS resolution and on redirects. At most 256 entries, no larger than /8 (IPv4) or /32 (IPv6). |
| `NV_SCAN_MAX_RATE` | Upper limit in requests per second (default 50, max 500). Netventory can ask for less, never more. |
| `NV_SCAN_WINDOW` | Optional window, e.g. `22:00-06:00`. Scans only run inside it; time zone via `TZ`. |
| `NV_CA_FILE` | PEM file of a private CA for Netventory |
| `NV_INSECURE_TLS` | `true` disables certificate verification (not recommended, logged as a warning) |
| `NV_LOG_LEVEL` | `debug`, `info` (default), `warn`, `error` |
| `NV_NAME` | Display name in Netventory (default: host name) |

Templates: only signed templates with a CVE id from `http/cves` and `network/cves` of the pinned
nuclei-templates release, without code/JavaScript/headless/file/DNS/WebSocket/WHOIS protocols, workflows,
flow scripts, fuzzing or out-of-band tests, and without the tags `intrusive`, `dos`, `fuzz`, `bruteforce`,
`oast`. Known limit: a redirect to an address outside `NV_SCAN_ALLOW` is blocked, and Nuclei then stops
testing that host, so its scan stays partial.

---

## Security model

The scanner sends traffic to devices that may be hostile, and takes instructions from a server that could be
compromised. The design keeps it from being turned into a tool against anything else:

| Threat | Control |
|---|---|
| Compromised Netventory or stolen token points the scanner at other networks | `NV_SCAN_ALLOW` is local and mandatory. It is enforced by Nuclei's dialer on every connection after DNS resolution and on redirects, not only on the target list. |
| Server pushes its own templates or code | Impossible: there is no template download. Templates are baked into the image, signed, read-only; the server can only choose among them by tag, CVE id and severity. |
| Template executes code, reads files or exfiltrates data | Code, JavaScript, headless, file, workflow and flow templates are excluded at build time **and** by the engine options; only signed templates load; Interactsh (out-of-band callbacks) is off; local file access and environment variables are disabled. |
| Templates tampered with in the image | The number of templates the engine loads is baked into the binary at build time. Nuclei skips templates with a broken signature, so any difference stops the scanner at start. |
| A parser bug is exploited by a scan response | In-process seccomp filter (installed before any scan, applies to all threads): no `execve`, `ptrace`, `mount`, `unshare`/`setns`, `bpf`, `io_uring`, `keyctl`, `perf_event_open`, kernel modules and more. An attacker cannot start a process. On top: distroless static image (no shell), user 65532, read-only root, `cap_drop: ALL`, `no-new-privileges`, `noexec` tmpfs. |
| Phone-home and telemetry | Update checks, PDCP upload and template downloads are off. The scanner also disables Go's default resolver and HTTP client, which stops the Nuclei SDK's built-in version check. Verified by packet capture: no traffic other than to Netventory and the targets. |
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

Commands: `run` (default), `selftest`, `scan <ip>…`, `healthcheck`, `version`.

Template updates: the `templates` workflow opens a pull request with the newest nuclei-templates release
and its tarball checksum every week. Pull requests opened by that workflow do not start CI on their own:
close and reopen the pull request (or push to it) before merging, then tag a patch release.

## License

[AGPL-3.0](LICENSE). Nuclei and nuclei-templates are MIT-licensed by ProjectDiscovery.
