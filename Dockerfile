# syntax=docker/dockerfile:1.7
# czlmail JMAP gateway. Build context is the repository root.

# Admin web (web/): a Next.js static export. The output does not depend on the
# target platform, so it is built once on the build host instead of under emulation.
FROM --platform=$BUILDPLATFORM node:24-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Gateway (server/): cross-compiled on the build host to a static musl binary for the
# target platform. Zig is the C compiler and linker for the target, which the bundled
# SQLite and ring need; nothing runs under emulation.
# RUST_VERSION must equal the channel in server/rust-toolchain.toml (checked below).
FROM --platform=$BUILDPLATFORM rust:1.100.1-slim-trixie AS build
ARG RUST_VERSION=1.100.1
ARG ZIG_VERSION=0.15.2
ARG CARGO_ZIGBUILD_VERSION=0.25.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
 && rm -rf /var/lib/apt/lists/* \
 && arch="$(uname -m)" \
 && curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${arch}-linux-${ZIG_VERSION}.tar.xz" \
    | tar -xJ -C /opt \
 && ln -s "/opt/zig-${arch}-linux-${ZIG_VERSION}/zig" /usr/local/bin/zig \
 && curl -fsSL "https://github.com/rust-cross/cargo-zigbuild/releases/download/v${CARGO_ZIGBUILD_VERSION}/cargo-zigbuild-${arch}-unknown-linux-gnu.tar.xz" \
    | tar -xJ -C /usr/local/bin --strip-components=1 \
 && zig version && cargo-zigbuild --version
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac > /rust-target \
 && rustup target add "$(cat /rust-target)"
WORKDIR /src
# The toolchain file would make rustup fetch clippy and rustfmt; the image already has
# the pinned toolchain.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} \
    CARGO_TERM_COLOR=never

# Dependencies first: a stub crate with the real manifest, so source edits reuse this layer.
# The manifest names a bench target; cargo refuses a manifest whose target file is missing,
# so an empty one stays in place for the real build too.
COPY server/Cargo.toml server/Cargo.lock server/rust-toolchain.toml ./
RUN grep -q "^channel = \"${RUST_VERSION}\"" rust-toolchain.toml \
    || { echo "RUST_VERSION ${RUST_VERSION} does not match server/rust-toolchain.toml" >&2; exit 1; }
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=czlmail-gateway-cargo-registry-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,id=czlmail-gateway-cargo-git-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/src/target,id=czlmail-gateway-target-${TARGETARCH},sharing=locked \
    mkdir -p src benches && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
 && cp src/main.rs benches/gateway_compare.rs \
 && cargo zigbuild --release --locked --target "$(cat /rust-target)" \
 && rm -rf src

COPY server/src ./src
COPY server/migrations ./migrations
ARG VERSION=dev
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=czlmail-gateway-cargo-registry-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,id=czlmail-gateway-cargo-git-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/src/target,id=czlmail-gateway-target-${TARGETARCH},sharing=locked \
    touch src/main.rs src/lib.rs \
 && GATEWAY_VERSION="${VERSION}" cargo zigbuild --release --locked --bin gateway --target "$(cat /rust-target)" \
 && mkdir -p /out && cp "target/$(cat /rust-target)/release/gateway" /out/gateway

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S -g 10001 gateway \
 && adduser -S -u 10001 -G gateway -h /data gateway \
 && mkdir -p /data && chown gateway:gateway /data
COPY --from=build /out/gateway /usr/local/bin/gateway
COPY --from=web /web/out /usr/share/czlmail-gateway/web
USER gateway
ENV GATEWAY_LISTEN=:8080 \
    GATEWAY_DATA_DIR=/data \
    GATEWAY_WEB_DIR=/usr/share/czlmail-gateway/web \
    TZ=UTC
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/gateway"]
