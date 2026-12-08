# Native Linux (arm64 on Apple Silicon) image for scripts/rust-port/local-gate.sh.
# Mirrors the ubuntu jobs "Rust", "Rust Miri" and "Rust port contract" in
# .github/workflows/ci.yml. Keep the pins in sync with that workflow.
# ponytail: same Ubuntu 24.04 as ubuntu-latest, but arm64 instead of x86_64;
# the final hosted CI run on the closing PR remains the x86_64 evidence.
# ubuntu:24.04 is pinned by tag and index digest (the digest moves when the tag
# is republished; refresh both together). Keep in sync with ubuntu-latest.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ARG NIGHTLY=nightly-2026-09-03
ARG RUST_VERSION=1.100.1
# Pinned rustup release; the per-target sha256 below comes from
# https://static.rust-lang.org/rustup/archive/<RUSTUP_VERSION>/<triple>/rustup-init.sha256
ARG RUSTUP_VERSION=1.29.3
# Pinned cargo-binstall release; the per-arch sha256 below is the GitHub
# release asset digest of cargo-binstall-<arch>-unknown-linux-musl.tgz.
ARG BINSTALL_VERSION=1.29.0

# Git from the git-core PPA: worktrees of this repository use the
# `relativeworktrees` extension, which needs git >= 2.48.
RUN apt-get update \
 && apt-get install -y --no-install-recommends software-properties-common gpg-agent \
 && add-apt-repository -y ppa:git-core/ppa \
 && apt-get install -y --no-install-recommends git gnupg2 perl python3 sudo ca-certificates curl \
      build-essential pkg-config \
 && rm -rf /var/lib/apt/lists/*

RUN userdel -r ubuntu 2>/dev/null; useradd -m -u 1000 -s /bin/bash dev \
 && echo 'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev

USER dev
ENV PATH=/home/dev/.cargo/bin:$PATH \
    CARGO_HOME=/home/dev/.cargo \
    RUSTUP_HOME=/home/dev/.rustup

RUN set -eu; \
    case "$(uname -m)" in \
        x86_64|amd64)  rustup_target=x86_64-unknown-linux-gnu;  rustup_sha256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55; \
                       binstall_sha256=c8e8f2b51819b8b58603d38419898a610b9e571182a3344afe5e728004c62609 ;; \
        aarch64|arm64) rustup_target=aarch64-unknown-linux-gnu; rustup_sha256=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282; \
                       binstall_sha256=0c68315ba8b896fdcade22d1b570466a5c0f042bf16f7ca7f45a1cec6b47157f ;; \
        *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${rustup_target}/rustup-init"; \
    printf '%s  %s\n' "${rustup_sha256}" /tmp/rustup-init > /tmp/rustup-init.sha256; \
    sha256sum -c /tmp/rustup-init.sha256; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --profile minimal --default-toolchain "${RUST_VERSION}" \
        --component clippy,rustfmt,llvm-tools-preview; \
    rm -f /tmp/rustup-init; \
    rustup toolchain install "${NIGHTLY}" --profile minimal --component miri,rust-src; \
    curl --proto '=https' --tlsv1.2 -fsSL -o /tmp/cargo-binstall.tgz \
        "https://github.com/cargo-bins/cargo-binstall/releases/download/v${BINSTALL_VERSION}/cargo-binstall-${rustup_target%%-*}-unknown-linux-musl.tgz"; \
    printf '%s  %s\n' "${binstall_sha256}" /tmp/cargo-binstall.tgz > /tmp/cargo-binstall.sha256; \
    sha256sum -c /tmp/cargo-binstall.sha256; \
    tar -xzf /tmp/cargo-binstall.tgz -C "${CARGO_HOME}/bin" cargo-binstall; \
    rm -f /tmp/cargo-binstall.tgz /tmp/cargo-binstall.sha256; \
    cargo binstall --no-confirm --locked \
      cargo-nextest@0.9.143 cargo-deny@0.20.2 cargo-audit@0.22.2 \
      cargo-hack@0.6.45 cargo-llvm-cov@0.9.0 cargo-fuzz@0.13.2; \
    git config --global safe.directory '*'; \
    git --version; \
    mkdir -p /home/dev/.cargo/registry /home/dev/target

# Area process contracts (make local-area, Linux lane): the workflows' own
# setup -- rust-cli-artifacts.yml (zsh, fish; bash ships with the base),
# rust-tui.yml (xvfb, xclip) and setup-python 3.13 (tui_contract.py asserts
# it; Ubuntu 24.04 ships 3.12, so python3.13 comes from deadsnakes). pyte goes
# into a venv under the target volume at run time. Appended last so the layers
# above stay cached.
RUN sudo add-apt-repository -y ppa:deadsnakes/ppa \
 && sudo apt-get update \
 && sudo apt-get install -y --no-install-recommends python3.13 python3.13-venv zsh fish xvfb xclip \
 && sudo rm -rf /var/lib/apt/lists/*

# Container git never auto-prunes worktrees: the repository's common dir is
# mounted read-write, host worktree paths do not exist in here, and a prune
# (explicit or via `git gc --auto`) would delete the host worktrees' admin dirs.
RUN sudo git config --system gc.auto 0 \
 && sudo git config --system gc.worktreePruneExpire never \
 && sudo git config --system maintenance.auto false
