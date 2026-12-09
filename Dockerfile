# Multi-stage build for Quantum Share API server
# Using 1.100 for edition2024 support (required by dependencies like idna_adapter 1.2.2)
FROM rust:1.100-alpine AS builder

# Install build dependencies
RUN apk add --no-cache musl-dev

# Create app directory
WORKDIR /app

# Copy workspace manifests
COPY Cargo.toml Cargo.lock ./
COPY crates/quantum-share-core/Cargo.toml crates/quantum-share-core/
COPY crates/quantum-share-api/Cargo.toml crates/quantum-share-api/
COPY crates/quantum-share-wasm/Cargo.toml crates/quantum-share-wasm/
COPY crates/quantum-share-cli/Cargo.toml crates/quantum-share-cli/

# Build dependencies (cache layer)
RUN mkdir -p crates/quantum-share-core/src crates/quantum-share-api/src crates/quantum-share-wasm/src crates/quantum-share-cli/src && \
    echo "fn main() {}" > crates/quantum-share-api/src/main.rs && \
    echo "fn main() {}" > crates/quantum-share-cli/src/main.rs && \
    echo "pub fn dummy() {}" > crates/quantum-share-core/src/lib.rs && \
    echo "pub fn dummy() {}" > crates/quantum-share-wasm/src/lib.rs && \
    cargo build --release -p quantum-share-api && \
    rm -rf crates/*/src

# Copy source code
COPY crates/quantum-share-core/src crates/quantum-share-core/src
COPY crates/quantum-share-api/src crates/quantum-share-api/src

# Build release binary
RUN cargo build --release -p quantum-share-api

# Runtime stage
FROM alpine:latest

# Install runtime dependencies
RUN apk add --no-cache ca-certificates

# Create non-root user
RUN addgroup -g 1000 quantum && \
    adduser -D -u 1000 -G quantum quantum

# Copy binary from builder
COPY --from=builder /app/target/release/quantum-share-api /usr/local/bin/quantum-share-api

# Switch to non-root user
USER quantum

# Expose port
EXPOSE 3000

# Run the server
CMD ["quantum-share-api"]
