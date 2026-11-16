# Stage 1: Build Frontend SPA
FROM node:22-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Build Rust Backend
FROM rust:1-trixie AS rust-builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
# Cache dependency compilation
RUN mkdir src && echo "pub fn _dummy() {}" > src/lib.rs && echo "fn main() {}" > src/main.rs
RUN cargo build --release && rm -rf src target/release/prompt_firewall* target/release/deps/*prompt_firewall* target/release/.fingerprint/prompt_firewall-*
COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release

# Stage 3: Minimal Runtime
FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=rust-builder /app/target/release/prompt_firewall /app/prompt_firewall
COPY --from=frontend-builder /app/frontend/dist /app/frontend/dist
COPY data/attack_corpus.jsonl /app/data/attack_corpus.jsonl

RUN mkdir -p /data

ENV HOST=0.0.0.0 \
    PORT=3000 \
    DATABASE_PATH=/data/prompt_firewall.db \
    FASTEMBED_CACHE_DIR=/data/fastembed_cache \
    CORPUS_PATH=/app/data/attack_corpus.jsonl \
    FRONTEND_DIST_DIR=/app/frontend/dist

EXPOSE 3000
VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -sf http://127.0.0.1:3000/v1/health || exit 1

CMD ["/app/prompt_firewall"]
