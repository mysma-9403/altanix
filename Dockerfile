# Multi-stage build: statically linked CLI (with the optional server feature) on a slim Debian base.
#
#   docker build -t altanix .
#   docker run --rm -v "$PWD":/work -e GEMINI_API_KEY altanix scan --local
#   docker run --rm -p 3000:3000 -e GITHUB_WEBHOOK_SECRET ... altanix serve --host 0.0.0.0

FROM rust:1-bookworm AS builder
WORKDIR /src

# Cache dependencies separately from the sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src prompts \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked --features server \
    && rm -rf src

COPY . .
RUN touch src/main.rs && cargo build --release --locked --features server

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 altanix
COPY --from=builder /src/target/release/altanix /usr/local/bin/altanix

ENV ALTANIX_CACHE_DIR=/home/altanix/.cache/altanix \
    ALTANIX_DATA_DIR=/data \
    RUST_LOG=warn,altanix=info
RUN mkdir -p /data /work && chown -R altanix:altanix /data /work /home/altanix
USER altanix
WORKDIR /work
EXPOSE 3000

ENTRYPOINT ["altanix"]
CMD ["--help"]
