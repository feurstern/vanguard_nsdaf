# Reproducible builder for the shipped `vanguard-firewall` binary.
#
#   docker build -f deploy/Dockerfile.builder -t vanguard-builder .
#   docker run --rm -v "$PWD:/src" -w /src vanguard-builder \
#       cargo build --release --locked
#
# The artifact lands at target/release/vanguard-firewall. Nothing else ships:
# the eBPF data plane is compiled here and embedded into that one file.
#
# ---------------------------------------------------------------------------
# THE BASE IMAGE MUST MATCH YOUR PRODUCTION DISTRO AND MAJOR VERSION.
#
# The binary links dynamically against this image's glibc. Debian 12 is 2.36,
# Ubuntu 22.04 is 2.35, RHEL 9 is 2.34 -- a binary built against a newer glibc
# than production's simply will not start there. This is the single most likely
# way to produce an artifact that passes every test and then fails on the edge.
# ---------------------------------------------------------------------------
FROM debian:12-slim

# Pin every moving part and record the resolved versions in the release notes.
#
# BPF_LINKER_VERSION: pin whatever resolves the first time; do not leave it
# floating. bpf-linker reads LLVM bitcode with the libLLVM it was built
# against, and LLVM reads only its own version or older -- so rustc's LLVM must
# be no NEWER than bpf-linker's. Installing bpf-linker with the same pinned
# toolchain that compiles the data plane satisfies that by construction rather
# than by luck.
#
# RUST_VERSION must match `rust-version` in the workspace Cargo.toml. That key
# is not decoration: it makes cargo's resolver pick dependency versions this
# toolchain can actually compile. Without it a transitive crate that raised its
# own MSRV gets selected and the build dies on a dependency nothing in this
# repo names -- which is how `cargo-platform 0.3.3 requires rustc 1.91` broke
# this image once. Raise both together, or neither.
ARG RUST_VERSION=1.90.0
ARG BPF_LINKER_VERSION=0.9.14

ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl build-essential pkg-config git \
        zlib1g-dev libzstd-dev \
    && rm -rf /var/lib/apt/lists/*

RUN curl -sSf https://sh.rustup.rs | sh -s -- -y \
        --default-toolchain "${RUST_VERSION}" --profile minimal \
    # bpfel-unknown-none is a tier-3 target with no precompiled core, so the
    # data-plane build needs -Z build-std, which needs rust-src. build.rs sets
    # RUSTC_BOOTSTRAP=1 to unlock it without requiring a nightly toolchain.
    && rustup component add rust-src --toolchain "${RUST_VERSION}"

RUN cargo "+${RUST_VERSION}" install bpf-linker \
        --version "${BPF_LINKER_VERSION}" --locked

# Fails the build here rather than 10 minutes into a compile with the
# unhelpful `ERROR llvm: Invalid record`.
RUN rustc "+${RUST_VERSION}" --version --verbose | grep LLVM \
    && command -v bpf-linker \
    && echo "toolchain pinned: rustc ${RUST_VERSION}, bpf-linker ${BPF_LINKER_VERSION}"

# build.rs defaults the inner data-plane toolchain to the literal string
# "stable", which drifts between releases. Pin it to the same version.
ENV VANGUARD_EBPF_TOOLCHAIN=${RUST_VERSION}

WORKDIR /src
CMD ["cargo", "build", "--release", "--locked"]
