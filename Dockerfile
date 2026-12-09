# Two images from one file:
#   docker build .              -> API server (the default, last stage)
#   docker build --target web . -> nginx serving the web app, proxying /api to the API

# ---- API ------------------------------------------------------------------
FROM rust:alpine AS api-builder
RUN apk add --no-cache musl-dev
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates/quantum-share-core/Cargo.toml crates/quantum-share-core/
COPY crates/quantum-share-api/Cargo.toml crates/quantum-share-api/
COPY crates/quantum-share-wasm/Cargo.toml crates/quantum-share-wasm/
COPY crates/quantum-share-cli/Cargo.toml crates/quantum-share-cli/
COPY crates/quantum-share-server/Cargo.toml crates/quantum-share-server/
COPY crates/quantum-share-worker/Cargo.toml crates/quantum-share-worker/

# Build dependencies once so source edits don't rebuild them.
RUN for c in core api wasm cli server worker; do mkdir -p crates/quantum-share-$c/src; done && \
    echo "fn main() {}" > crates/quantum-share-api/src/main.rs && \
    echo "fn main() {}" > crates/quantum-share-cli/src/main.rs && \
    for c in core wasm server worker; do echo "pub fn dummy() {}" > crates/quantum-share-$c/src/lib.rs; done && \
    cargo build --release -p quantum-share-api && \
    rm -rf crates/*/src

COPY crates/ crates/
# Cargo skips the rebuild if the placeholder mtimes look newer than the real sources.
RUN touch crates/*/src/*.rs && cargo build --release -p quantum-share-api

# ---- Web ------------------------------------------------------------------
# The web build output doesn't depend on the CPU, so these stages run on the build machine's
# platform and a multi-arch build only needs the final nginx stage per platform.
FROM --platform=$BUILDPLATFORM rust:slim AS wasm-builder
ARG WASM_PACK_VERSION=0.15.1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/* && \
    curl -sSfL "https://github.com/rustwasm/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-$(uname -m)-unknown-linux-musl.tar.gz" \
      | tar xz --strip-components=1 -C /usr/local/bin "wasm-pack-v${WASM_PACK_VERSION}-$(uname -m)-unknown-linux-musl/wasm-pack" && \
    rustup target add wasm32-unknown-unknown
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN wasm-pack build crates/quantum-share-wasm --release --target web \
      --out-dir /wasm --out-name quantum_share_wasm --no-pack

FROM --platform=$BUILDPLATFORM node:24-slim AS web-builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
COPY --from=wasm-builder /wasm ./src/wasm
RUN npm run build

FROM nginx:alpine AS web
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=web-builder /app/web/dist /usr/share/nginx/html

# ---- API runtime (default target) -------------------------------------------
FROM alpine:latest AS api
RUN apk add --no-cache ca-certificates && \
    addgroup -g 1000 quantum && \
    adduser -D -u 1000 -G quantum quantum
COPY --from=api-builder /app/target/release/quantum-share-api /usr/local/bin/quantum-share-api
USER quantum
EXPOSE 3000
CMD ["quantum-share-api"]
