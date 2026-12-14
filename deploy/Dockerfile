# Sentinel services image: the Sentinel service (relay, gateway, registry, intel), the
# oblivious relay and the institution beacon service, plus the `sentinel` tool for checks
# (`sentinel registry verify`, `sentinel verify-call`). One image, three services; see
# docs/OPERATIONS.md. Root keys never go in this image or on a server: registry releases
# are signed offline.
#
#   docker build -f deploy/Dockerfile -t sentinel-services .

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
# rust-toolchain.toml pins the compiler; rustup installs it on first use.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sentinel-relay-svc -p sentinel-beacon-svc -p sentinel-cli \
 && mkdir -p /out \
 && cp target/release/sentinel-relay-svc target/release/sentinel-oblivious-relay \
       target/release/sentinel-beacon-svc target/release/sentinel /out/

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin sentinel \
 && mkdir -p /data && chown sentinel /data
COPY --from=build /out/ /usr/local/bin/
USER sentinel
WORKDIR /data
VOLUME ["/data"]
# No default command: compose (or the host) chooses which service this container runs.
