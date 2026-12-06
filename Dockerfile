# syntax=docker/dockerfile:1
# Symaira Vault container image: the static musl Rust `symvault` CLI on Alpine.
#
# The build stage runs on the *build* platform and cross-compiles to the target
# architecture with cargo-zigbuild, i.e. the same recipe GoReleaser's rust
# builder uses for the Linux release archives (static musl, cargo-auditable so
# the dependency list is embedded in the binary). That keeps multi-arch builds
# off QEMU for the compile step.
#
# Tool versions are pinned; keep them in sync with .github/workflows/release.yml.
#
# Container images are pinned by tag and digest. The tag keeps the version
# readable, the digest is what makes the build reproducible: when the tag is
# republished, RUST_IMAGE must be refreshed with the new index digest
# (docker buildx imagetools inspect rust:<version>-bookworm). RUST_VERSION and
# the tag in RUST_IMAGE are bumped together; the build stage verifies the pull
# really contains that toolchain.
ARG RUST_VERSION=1.100.1
ARG RUST_IMAGE=rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85
ARG ZIG_VERSION=0.17.0
ARG CARGO_ZIGBUILD_VERSION=0.23.4
ARG CARGO_AUDITABLE_VERSION=0.7.5

# Build stage
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS build
ARG RUST_VERSION
ARG TARGETARCH
ARG ZIG_VERSION
ARG CARGO_ZIGBUILD_VERSION
ARG CARGO_AUDITABLE_VERSION
# SYMVAULT_VERSION is the only stamp the Rust CLI reads (option_env! in
# crates/symvault-cli/src/main.rs). Release builds pass the tag version.
ARG SYMVAULT_VERSION=dev

# Guard against a stale digest: fail here instead of cross-compiling with a
# toolchain other than the one RUST_VERSION advertises.
RUN rustc --version | grep -qE "^rustc ${RUST_VERSION}( |$)" \
    || { echo "rust image does not provide RUST_VERSION=${RUST_VERSION}" >&2; exit 1; }

# The image's own toolchain is the pinned one; do not let rust-toolchain.toml
# download extra components (clippy, rustfmt, llvm-tools) into the build.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}

# Zig comes from the pinned `ziglang` wheel; cargo-zigbuild finds it as
# `python3 -m ziglang` when no `zig` is on PATH. The wheel and its hashes live
# in scripts/zig-requirements.txt because pip cannot hash-pin an inline
# `ziglang==${ZIG_VERSION}` argument; the guard keeps the two versions equal.
COPY scripts/zig-requirements.txt /tmp/zig-requirements.txt
RUN grep -qE "^ziglang==${ZIG_VERSION}([[:space:]]|$)" /tmp/zig-requirements.txt \
    || { echo "scripts/zig-requirements.txt does not pin ziglang==${ZIG_VERSION}" >&2; exit 1; }
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/zig \
    && /opt/zig/bin/pip install --no-cache-dir --require-hashes \
        -r /tmp/zig-requirements.txt
ENV PATH="/opt/zig/bin:${PATH}"
RUN cargo install --locked "cargo-zigbuild@${CARGO_ZIGBUILD_VERSION}" "cargo-auditable@${CARGO_AUDITABLE_VERSION}"

WORKDIR /src
COPY . .
RUN set -eu; \
    case "${TARGETARCH}" in \
        amd64) triple=x86_64-unknown-linux-musl ;; \
        arm64) triple=aarch64-unknown-linux-musl ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rustup target add "${triple}"; \
    SYMVAULT_VERSION="${SYMVAULT_VERSION}" cargo auditable zigbuild \
        --release --locked --target "${triple}" -p symvault-cli --bin symvault; \
    install -D "target/${triple}/release/symvault" /out/symvault

# Final stage. git is a hard runtime dependency
# (docs/adr/0033-git-binary-runtime-dependency.md). Pinned by tag and index
# digest; refresh the digest (docker buildx imagetools inspect alpine:<v>) and
# the tag together when moving to a new Alpine minor.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

RUN apk add --no-cache ca-certificates git tzdata

RUN addgroup -S symvault && adduser -S symvault -G symvault -h /home/symvault

COPY --from=build /out/symvault /usr/bin/symvault

RUN mkdir -p /home/symvault/.symvault && chown -R symvault:symvault /home/symvault/.symvault

USER symvault

VOLUME ["/home/symvault/.symvault"]

LABEL org.opencontainers.image.title="Symvault Vault"
LABEL org.opencontainers.image.description="Modern CLI password manager with age encryption"
LABEL org.opencontainers.image.url="https://github.com/danieljustus/symaira-vault"
LABEL org.opencontainers.image.source="https://github.com/danieljustus/symaira-vault"
LABEL org.opencontainers.image.licenses="Apache-2.0"

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["symvault", "version"]

ENTRYPOINT ["symvault"]
CMD ["--help"]
