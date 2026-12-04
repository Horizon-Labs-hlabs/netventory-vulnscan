# syntax=docker/dockerfile:1
# netventory-vulnscan – hardened vulnerability scanner for Netventory.
#
# Build: the Go stage runs natively on the build host ($BUILDPLATFORM) and
# cross-compiles, so multi-arch builds need no QEMU. It
#   1. downloads the pinned nuclei-templates release (checksum-verified),
#   2. selects only signed CVE templates with http/tcp/ssl requests,
#   3. runs the tests and the scanner's self-test against exactly these
#      templates (signatures, protocols, sandbox, no default egress),
#   4. bakes the loaded template count into the binary: a different count at
#      runtime stops the scanner.
# Runtime: distroless static (no shell, no package manager), non-root,
# templates read-only. Base images are pinned by digest (Renovate).

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go
ARG TEMPLATES_VERSION=10.5.4
ARG TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2
ADD --checksum=sha256:${TEMPLATES_SHA256} https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${TEMPLATES_VERSION}.tar.gz /tmp/templates.tar.gz
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local HOME=/tmp
COPY go.mod go.sum ./
COPY third_party ./third_party
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY tools ./tools
RUN mkdir -p /tmp/release /out/templates \
 && tar -xzf /tmp/templates.tar.gz -C /tmp/release --strip-components=1 \
 && go run ./tools/templatesel /tmp/release /out/templates \
 && rm -rf /tmp/release /tmp/templates.tar.gz
ARG VERSION=dev
ARG TARGETOS=linux TARGETARCH
# The count baked into the binary is what the engine itself loads from the
# selected set (a first native self-test run measures it); the runtime
# self-test then refuses to start on any other count.
RUN go vet ./... \
 && go test ./... \
 && go build -trimpath -buildvcs=false -o /tmp/measure ./cmd/netventory-vulnscan \
 && COUNT=$(NV_TEMPLATES_DIR=/out/templates /tmp/measure selftest | sed -n 's/^ok: \([0-9][0-9]*\) templates loaded.*/\1/p') \
 && test -n "$COUNT" \
 && LDFLAGS="-s -w -X main.version=${VERSION} -X main.templatesVersion=v${TEMPLATES_VERSION} -X main.templatesCount=${COUNT}" \
 && go build -trimpath -buildvcs=false -ldflags="${LDFLAGS}" -o /tmp/selftest ./cmd/netventory-vulnscan \
 && NV_TEMPLATES_DIR=/out/templates /tmp/selftest selftest \
 && GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="${LDFLAGS}" -o /out/netventory-vulnscan ./cmd/netventory-vulnscan \
 && chmod -R a-w /out/templates

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=dev
LABEL org.opencontainers.image.title="netventory-vulnscan" \
      org.opencontainers.image.description="Hardened vulnerability scanner agent for Netventory (signed Nuclei CVE templates)" \
      org.opencontainers.image.vendor="Horizon Labs" \
      org.opencontainers.image.url="https://hlabs.biz" \
      org.opencontainers.image.source="https://github.com/Horizon-Labs-hlabs/netventory-vulnscan" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=go --chown=0:0 /out/templates /opt/nuclei-templates
COPY --from=go --chown=0:0 --chmod=0555 /out/netventory-vulnscan /netventory-vulnscan
# The engine keeps its config and cache in $HOME: mount a tmpfs on /tmp.
ENV HOME=/tmp
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 CMD ["/netventory-vulnscan", "healthcheck"]
ENTRYPOINT ["/netventory-vulnscan"]
CMD ["run"]
