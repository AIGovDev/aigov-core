# AIGov Core runtime image (aigov_audit ledger HTTP service).
#
# Clean build from the repository (no cached layers):
#   docker build --no-cache -t aigov-core:local .
#
# Runtime contract (see docs/operations/container-runtime.md):
#   - non-root user 1000:1000
#   - read-only root filesystem; writable paths are the ledger volume and /tmp (tmpfs)
#   - signed policy bundle and trust store are mounted read-only at /app/policies
#   - no source, tests, migrations directory, or unsigned policy files in this image
#   - migrations are compiled into the binary (sqlx::migrate!), so no source path is needed at runtime

# base image rust:1-bookworm pinned by digest; refresh deliberately (Dependabot or manual review)
FROM rust:1-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS builder
# The source revision the image is built from (the commit SHA). Compiled into the binary and reported by /health as build_revision.
ARG AIGOV_BUILD_REVISION=unknown
ENV AIGOV_BUILD_REVISION=${AIGOV_BUILD_REVISION}

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    libpq-dev \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Only what the binary needs to compile: manifest, lock file, sources, and embedded migrations.
COPY rust/Cargo.toml rust/Cargo.lock ./
COPY rust/src ./src
COPY rust/migrations ./migrations

RUN cargo build --locked --release --bin aigov_audit \
  && strip target/release/aigov_audit \
  && cp target/release/aigov_audit /aigov_audit

# base image debian:bookworm-slim pinned by digest; refresh deliberately (Dependabot or manual review)
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS runtime

# Package sources are pinned to a Debian snapshot (snapshot.debian.org) at a fixed date. Every build then installs the same package
# versions, so the image is reproducible. Moving this date is the security-update procedure: see docs/operations/container-reproducibility.md.
ARG DEBIAN_SNAPSHOT=20261209T000000Z
RUN rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources \
  && printf '%s\n' \
    "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm main" \
    "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm-updates main" \
    "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} bookworm-security main" \
    > /etc/apt/sources.list.d/snapshot.list \
  && printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/10-snapshot

# The package manager writes its own logs and the linker writes a cache while packages install. They record the time of this run,
# so they are removed in the same layer: the image then holds only package content and configuration.
RUN apt-get update \
  && apt-get upgrade -y --no-install-recommends \
  && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    libpq5 \
  && apt-get install -y --no-install-recommends --only-upgrade libpam0g libpam-modules libpam-modules-bin libpam-runtime \
  && rm -rf /var/lib/apt/lists/* /var/log/apt /var/log/dpkg.log /var/log/alternatives.log /var/cache/ldconfig/aux-cache /var/cache/debconf/*-old \
  && groupadd --system --gid 1000 aigov \
  && useradd --system --uid 1000 --gid aigov --home-dir /nonexistent --shell /usr/sbin/nologin aigov \
  && mkdir -p /app/policies /var/lib/aigov/ledger \
  && chown root:root /app /app/policies \
  && chmod 0555 /app /app/policies \
  && chown aigov:aigov /var/lib/aigov /var/lib/aigov/ledger \
  && chmod 0700 /var/lib/aigov /var/lib/aigov/ledger

COPY --from=builder /aigov_audit /app/aigov_audit
RUN chown root:root /app/aigov_audit && chmod 0555 /app/aigov_audit

# Modification times. BuildKit's rewrite-timestamp did not cover every entry: directories and files created by RUN steps kept the
# wall-clock time of the build (observed between two runs of the same commit). The last step sets every entry newer than the source
# date to that date, so the layers depend on the commit and not on when they were built. Without a source date, nothing changes.
ARG SOURCE_DATE_EPOCH=
# The build bind-mounts /etc/hosts, /etc/resolv.conf and /sys read-only. They are runtime mounts, not image content, and are skipped.
RUN if [ -n "${SOURCE_DATE_EPOCH}" ]; then find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /etc/hosts -o -path /etc/hostname -o -path /etc/resolv.conf \) -prune -o -newermt "@${SOURCE_DATE_EPOCH}" -print0 | xargs -0 -r touch -h -d "@${SOURCE_DATE_EPOCH}"; fi

# Runtime configuration is supplied at deploy time, never baked into the image:
#   DATABASE_URL, AIGOV_API_KEYS, AIGOV_API_KEYS_JSON, AIGOV_POLICY_TRUST_ED25519_JSON, AIGOV_POLICY_BUNDLE_FILE
ARG AIGOV_BUILD_REVISION=unknown
LABEL org.opencontainers.image.revision="${AIGOV_BUILD_REVISION}"
ENV AIGOV_BIND=0.0.0.0:8088 \
    AIGOV_POLICY_DIR=/app/policies \
    AIGOV_ENVIRONMENT=prod \
    AIGOV_LEDGER_DIR=/var/lib/aigov/ledger \
    AIGOV_AUTO_MIGRATE=false \
    HOME=/nonexistent

WORKDIR /app

EXPOSE 8088

USER 1000:1000

# Health probe without curl: open a TCP connection to the service and read the status line.
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=6 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8088 && printf 'GET /health HTTP/1.0\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200 '"]

ENTRYPOINT ["/app/aigov_audit"]
