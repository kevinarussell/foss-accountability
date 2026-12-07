# Multi-stage Dockerfile for foss-accountability (Pi-hole v6 sidecar or standalone daemon)
# Build lightweight Pi-hole sidecar without neural weights:
#   docker build -f packaging/docker/Dockerfile --build-arg CARGO_ARGS="--no-default-features" -t foss-accountability:slim .
# Build full image (includes pure-Rust Candle neural classifier):
#   docker build -f packaging/docker/Dockerfile -t foss-accountability:latest .

FROM rust:1.94-bookworm AS builder
WORKDIR /src

ARG CARGO_ARGS=""

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release ${CARGO_ARGS} --bin foss-accountability

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /data fossacct

COPY --from=builder /src/target/release/foss-accountability /usr/local/bin/foss-accountability

USER fossacct
WORKDIR /data
ENV XDG_CONFIG_HOME=/config
ENV XDG_DATA_HOME=/data
ENV RUST_LOG=info

VOLUME ["/config", "/data"]
EXPOSE 38421/tcp 5353/udp 5353/tcp

ENTRYPOINT ["/usr/local/bin/foss-accountability"]
CMD ["--config", "/config/config.toml", "run"]
