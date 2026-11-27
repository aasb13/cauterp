# syntax=docker/dockerfile:1
#
# cauterp — multi-stage Docker image.
#
# Build:    docker build -t cauterp .
# (or)      docker compose build
# Run:      docker compose up -d        (see docker-compose.yml)
# (or)      docker run --rm -p 443:8443 -p 80:8080 \
#                 -v "$PWD/config.yaml:/etc/cauterp/config.yaml:ro" \
#                 -v "$PWD/certs:/etc/cauterp/certs:ro" \
#                 cauterp
#
# The daemon terminates TLS with its own loaded certs and forwards *plain* HTTP
# to backends, so it needs no system CA bundle at runtime. It handles SIGTERM
# (graceful shutdown, drains in-flight connections) and SIGHUP (hot-reload of
# config + certs) itself, so running it as PID 1 — no init wrapper — is correct
# and lets `docker stop` / `docker compose kill -s SIGHUP` reach it directly.

# ─── Builder ─────────────────────────────────────────────────────────────────
# Compiles the release binary. rama's default crypto provider is aws-lc-rs,
# which vendors and compiles the aws-lc C library, so the builder needs a C
# toolchain + cmake + perl. `rust:1-bookworm` satisfies the MSRV (1.96) and
# matches the runtime image's glibc (Debian 12).
FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake perl pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Cache dependencies separately from the source: build against a dummy main
# first so dependency compilation is reused across source-only changes. The
# cache mounts (BuildKit) persist the cargo registry and the build target
# across `docker build` invocations for faster rebuilds. `--locked` keeps the
# image on the committed dependency set: a build must never quietly resolve a
# newer crate than Cargo.lock pins.
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/app/target,sharing=locked \
    mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

# Real source + final build. The binary is copied OUT of the cache-mounted
# target dir into the layer fs so the runtime stage can COPY it (cache mounts
# are ephemeral and not part of the committed layer).
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/app/target,sharing=locked \
    touch src/main.rs && cargo build --release --locked \
    && /app/target/release/cauterp --version \
    && cp /app/target/release/cauterp /cauterp

# ─── Runtime ─────────────────────────────────────────────────────────────────
# Minimal glibc base matching the builder (bookworm). ca-certificates is cheap
# insurance in case a future build enables outbound TLS (the current proxy only
# does plain-HTTP to backends, so it is not strictly required).
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    # Non-root daemon user (mirrors the systemd unit's User=cauterp).
    && groupadd --system --gid 911 cauterp \
    && useradd --system --uid 911 --gid 911 --no-create-home --home-dir /nonexistent cauterp \
    # Runtime directories at the binary's default paths. config + certs are
    # mounted read-only from the host; the log dir must be writable. /run/cauterp
    # is where the default control socket (/run/cauterp/control.sock) binds —
    # without it the daemon logs "failed to bind control socket" and runs
    # without its admin channel.
    && install -d -o cauterp -g cauterp -m 0750 /etc/cauterp /etc/cauterp/certs /var/log/cauterp /run/cauterp

COPY --from=builder /cauterp /usr/local/bin/cauterp

# Fail the build, not the first `docker run`, if the binary cannot execute on
# this base image (a glibc or dynamic-linker mismatch between builder and
# runtime is the classic way a multi-stage Rust image dies at start-up).
RUN cauterp --version

# Default to unprivileged ports inside the container so the daemon can run as
# non-root WITHOUT CAP_NET_BIND_SERVICE. Override via env (docker-compose.yml
# `environment:`) or CLI flags. To bind 443/80 inside the container instead, set
# these to 0.0.0.0:443 / 0.0.0.0:80 and add `cap_add: [NET_BIND_SERVICE]`.
ENV CAUTERP_HTTPS_ADDR=0.0.0.0:8443 \
    CAUTERP_HTTP_ADDR=0.0.0.0:8080 \
    RUST_LOG=info

USER cauterp

EXPOSE 8443 8080

# PID 1 is cauterp directly — it handles SIGTERM/SIGINT/SIGHUP itself.
ENTRYPOINT ["/usr/local/bin/cauterp"]