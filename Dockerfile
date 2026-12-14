# syntax=docker/dockerfile:1
# Multi-stage static musl build for EdgeAgentsTools v1.1.4 (~2.5-3 MB FROM scratch OCI image)
FROM rust:1.86-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY grammar ./grammar
COPY crates ./crates
RUN CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="--remap-path-prefix=/root=/home -C target-feature=+crt-static" \
    cargo build --locked --profile static-release --target x86_64-unknown-linux-musl -p sculta-edgetools --bin edgetools-sculta-rs \
 && strip target/x86_64-unknown-linux-musl/static-release/edgetools-sculta-rs

# Ultra-minimal zero-trust scratch image running strictly as non-root 65532:65532
FROM scratch
COPY --from=builder --chmod=0555 /src/target/x86_64-unknown-linux-musl/static-release/edgetools-sculta-rs /usr/local/bin/edgetools-sculta-rs
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/edgetools-sculta-rs"]
