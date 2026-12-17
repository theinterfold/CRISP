# Canonical build environments of the two OpenVM guests. A guest's exe commitment is a hash of its
# memory image, which embeds the absolute path of the project, of $CARGO_HOME and of the toolchain,
# so a build is reproducible only inside a fixed environment. Build with
# `scripts/repro-build.sh build <guest> <output-directory>`, which feeds the source in on stdin.
#
# guest        the compute guest (guest/), exactly as the image that is live on mainnet was built
#              (0x0018def6…, image 0xf810…): that deployment was made by a user `ace`, in
#              /home/ace/agent/v020-openvm/crisp, with the default rustup and cargo homes.
#              Neither the path nor the user can change without changing the commitment.
# guest-avail  the availability guest (guest-avail/): neutral fixed paths under /build, and
#              the cargo and rustup roots remapped in the panic strings.
#
# Do not install `protoc` here: the build script of `fhe` 0.6.0 regenerates its protobuf sources with
# prost when `protoc` is on the PATH and otherwise uses the checked-in ones, and the pins were
# made without it. `build.sh` refuses to run if it finds one.
FROM --platform=linux/amd64 ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS base
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git build-essential pkg-config libssl-dev cmake m4 clang lld \
      jq xz-utils \
    && rm -rf /var/lib/apt/lists/*
# cargo-openvm v2.0.2 (59a69b8), the published binary checked against its SHA-256.
ARG CARGO_OPENVM_SHA256=c2a1d63a96c093a4969c799f3021fb991b0c51f56b53f26e3468d2d13676de2f
RUN curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors \
      https://github.com/openvm-org/openvm/releases/download/v2.0.2/cargo-openvm-v2.0.2-x86_64-unknown-linux-gnu.tar.gz \
      -o /tmp/cargo-openvm.tar.gz \
 && echo "${CARGO_OPENVM_SHA256}  /tmp/cargo-openvm.tar.gz" | sha256sum --check \
 && tar -xzf /tmp/cargo-openvm.tar.gz -C /usr/local/bin cargo-openvm \
 && rm /tmp/cargo-openvm.tar.gz
COPY build.sh /usr/local/bin/openvm-build
ARG RUST_TOOLCHAIN=1.91.1
# The toolchain that `cargo openvm build` compiles the guest with. cargo-openvm v2.0.2 hardcodes
# this very version, so changing it alone breaks the build instead of changing the guest; `build.sh`
# reads it from here to report it.
ARG OPENVM_RUST_TOOLCHAIN=nightly-2026-01-18
ENV OPENVM_RUST_TOOLCHAIN=${OPENVM_RUST_TOOLCHAIN}

FROM base AS guest
RUN useradd -m -d /home/ace -s /bin/bash ace
USER ace
ENV HOME=/home/ace
WORKDIR /home/ace
# rustup into the default /home/ace/.rustup and /home/ace/.cargo (CARGO_HOME and RUSTUP_HOME unset).
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain ${RUST_TOOLCHAIN} \
 && /home/ace/.cargo/bin/rustup toolchain install ${OPENVM_RUST_TOOLCHAIN} --profile minimal -c rust-src \
 && /home/ace/.cargo/bin/rustup default ${RUST_TOOLCHAIN}
ENV PATH=/home/ace/.cargo/bin:$PATH
# The aggregation keys that `cargo openvm commit` needs.
RUN cargo openvm setup
ENV OPENVM_GUEST=guest \
    OPENVM_WORKDIR=/home/ace/agent/v020-openvm/crisp \
    OPENVM_RUSTFLAGS="--cfg crisp_openvm --cfg crisp_fhe_optimized"
ENTRYPOINT ["/usr/local/bin/openvm-build"]

FROM base AS guest-avail
RUN useradd -m -d /build/home -s /bin/bash build && mkdir -p /build/cargo /build/rustup /build/crisp \
 && chown -R build /build
USER build
ENV HOME=/build/home CARGO_HOME=/build/cargo RUSTUP_HOME=/build/rustup
WORKDIR /build
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain ${RUST_TOOLCHAIN} \
 && /build/cargo/bin/rustup toolchain install ${OPENVM_RUST_TOOLCHAIN} --profile minimal -c rust-src \
 && /build/cargo/bin/rustup default ${RUST_TOOLCHAIN}
ENV PATH=/build/cargo/bin:$PATH
RUN cargo openvm setup
ENV OPENVM_GUEST=guest-avail \
    OPENVM_WORKDIR=/build/crisp \
    OPENVM_RUSTFLAGS="--remap-path-prefix=/build/cargo=/cargo --remap-path-prefix=/build/rustup=/rustup"
ENTRYPOINT ["/usr/local/bin/openvm-build"]
