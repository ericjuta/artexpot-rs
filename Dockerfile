# syntax=docker/dockerfile:1.7

# Multi-stage build for the artexpot-rs defensive honeypot & shield stack.
# Targets: artexpot-server, artexpot-s3, artexpot-listener, artexpot-shield, artexpot-ctl

FROM rust:1-bookworm AS builder

WORKDIR /src

COPY Cargo.toml Cargo.lock LICENSE ./
COPY crates ./crates

RUN cargo build --release --locked --workspace

FROM debian:bookworm-slim AS runtime-base

LABEL org.opencontainers.image.title="artexpot-rs" \
      org.opencontainers.image.description="Formally verified, defensive-only Rust honeypot and web deception stack" \
      org.opencontainers.image.licenses="PolyForm-Noncommercial-1.0.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 artexpot \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin --no-create-home artexpot \
    && install -d -o 10001 -g 10001 -m 0750 /state /var/log/artexpot-s3 /var/log/artexpot-listener /var/lib/artexpot-shield /run/artexpot-canary \
    && install -d -o 10001 -g 10001 -m 0700 /etc/artexpot-listener \
    && install -d -o 10001 -g 10001 -m 0755 /decoy

USER 10001:10001

FROM runtime-base AS artexpot-server
COPY --from=builder /src/target/release/artexpot-server /usr/local/bin/artexpot-server
EXPOSE 18080
ENTRYPOINT ["/usr/local/bin/artexpot-server"]

FROM runtime-base AS artexpot-s3
COPY --from=builder /src/target/release/artexpot-s3 /usr/local/bin/artexpot-s3
EXPOSE 18090
ENTRYPOINT ["/usr/local/bin/artexpot-s3"]

FROM runtime-base AS artexpot-listener
COPY --from=builder /src/target/release/artexpot-listener /usr/local/bin/artexpot-listener
EXPOSE 62311
ENTRYPOINT ["/usr/local/bin/artexpot-listener"]

FROM runtime-base AS artexpot-shield
COPY --from=builder /src/target/release/artexpot-shield /usr/local/bin/artexpot-shield
EXPOSE 18070
ENTRYPOINT ["/usr/local/bin/artexpot-shield"]

FROM runtime-base AS artexpot-ctl
COPY --from=builder /src/target/release/artexpot-ctl /usr/local/bin/artexpot-ctl
COPY --chmod=0755 deploy/init-state.sh /usr/local/bin/init-state.sh
ENTRYPOINT ["/usr/local/bin/artexpot-ctl"]
