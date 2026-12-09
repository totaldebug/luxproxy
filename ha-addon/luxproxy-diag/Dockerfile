ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-debian:bookworm
FROM rust:1.85-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
  perl \
  make \
  gcc \
  libc6-dev \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM ${BUILD_FROM}
RUN apt-get update && apt-get install -y --no-install-recommends jq ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/luxproxy-diag /usr/local/bin/luxproxy-diag
COPY ha-addon/luxproxy-diag/run.sh /run.sh
RUN chmod a+x /run.sh

CMD ["/run.sh"]
