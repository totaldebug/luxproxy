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

# Optional compile-time defaults (left empty in public source builds)
ARG LUXPROXY_DEFAULT_PSK_IDENTITY=""
ARG LUXPROXY_DEFAULT_SALT=""
ARG LUXPROXY_DEFAULT_HASH_ALG=""
ARG LUXPROXY_DEFAULT_CONCAT_ORDER=""
ARG LUXPROXY_DEFAULT_PSK_BYTES=""
ARG LUXPROXY_DEFAULT_CIPHER_SUITE=""
ARG LUXPROXY_DEFAULT_GITHUB_REPO=""

RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/luxproxy-diag /usr/local/bin/luxproxy-diag
ENTRYPOINT ["/usr/local/bin/luxproxy-diag"]
