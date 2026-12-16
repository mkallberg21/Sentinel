# Fuzzing image (docs/ASSURANCE.md): the pinned stable compiler for the product, plus a
# pinned nightly and cargo-fuzz for libFuzzer builds. No keys, secrets or customer data
# go in; the source is mounted at /src and fuzz data at /data.
FROM rust:1.100.0-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ make git python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
ARG NIGHTLY=nightly-2026-12-10
ARG CARGO_FUZZ=0.13.2
ENV NIGHTLY=${NIGHTLY}
# the repository's rust-toolchain.toml asks for these; without them every run would try to
# download them, and fuzz runs have no network
RUN rustup component add clippy rustfmt --toolchain 1.100.0
RUN rustup toolchain install ${NIGHTLY} --profile minimal --component llvm-tools-preview \
 && cargo install cargo-fuzz --version ${CARGO_FUZZ} --locked \
 && rm -rf /usr/local/cargo/registry
# native-tls (mail and HTTPS clients in sentinel-ffi) links OpenSSL on Linux
RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
# symbolized stack traces for triage
RUN apt-get update && apt-get install -y --no-install-recommends llvm-14 && rm -rf /var/lib/apt/lists/*
ENV ASAN_SYMBOLIZER_PATH=/usr/bin/llvm-symbolizer-14
WORKDIR /src/fuzz
