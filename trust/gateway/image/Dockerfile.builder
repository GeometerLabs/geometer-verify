# Dockerfile.builder: the pinned build environment for the sealed gateway image (gateway/image/README.md).
# Three targets, each built by build.sh with `docker build --target NAME --output ...`:
#   llama   compiles llama.cpp's `llama-server` for CPU (static, no CPU-specific flags, so the result does not
#           depend on the CPU of the machine that builds it)
#   gateway compiles `trust-gateway` from gateway/ with the pinned Rust toolchain
#   mkosi   the image builder: mkosi + the tools it calls, from the pinned Debian snapshot
# Build context is a staged copy of the repository's gateway, verifier and (public repository) agents folders,
# made by build.sh, laid out like the repository; GATEWAY_REL says where the gateway is in it ("trust/gateway" or "gateway").
#
# Arguments come from inputs.lock (build.sh passes them), so this file holds no versions of its own.
ARG DEBIAN_IMAGE
ARG RUST_IMAGE

# ---------------------------------------------------------------------------------------------------------------
FROM ${DEBIAN_IMAGE} AS base
ARG DEBIAN_SNAPSHOT
# Point apt at the snapshot (and nowhere else). `Check-Valid-Until=false` because old snapshots are expired
# by design; the signature of the archive is still checked.
RUN rm -f /etc/apt/sources.list.d/* /etc/apt/sources.list \
 && printf 'Acquire::Check-Valid-Until "false";\nAPT::Install-Recommends "false";\n' > /etc/apt/apt.conf.d/99snapshot \
 && printf 'Types: deb\nURIs: https://snapshot.debian.org/archive/debian/%s/\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n' "$DEBIAN_SNAPSHOT" > /etc/apt/sources.list.d/snapshot.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates

# ---------------------------------------------------------------------------------------------------------------
FROM base AS llama-build
ARG LLAMA_CPP_SHA256
ARG LLAMA_CPP_TAG
RUN apt-get install -y --no-install-recommends build-essential cmake curl
WORKDIR /src
# Download, then refuse anything whose hash is not the pinned one.
RUN curl -fsSL -o llama.tgz "https://github.com/ggml-org/llama.cpp/archive/refs/tags/${LLAMA_CPP_TAG}.tar.gz" \
 && echo "${LLAMA_CPP_SHA256}  llama.tgz" | sha256sum -c - \
 && tar xzf llama.tgz --strip-components=1 && rm llama.tgz
# GGML_NATIVE=OFF: do not tune for the builder's CPU (it would change the binary per machine). AVX2/FMA/F16C/BMI2
# are on because every AMD Milan or newer core has them (the only CPUs SEV-SNP exists on). OpenSSL and curl are
# off: the model server must never reach out, and it is never TLS-terminating (the gateway is).
# The -ffile-prefix-map flags remove the build directory from the binary; SOURCE_DATE_EPOCH is for archives.
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
      -DGGML_NATIVE=OFF -DGGML_AVX2=ON -DGGML_FMA=ON -DGGML_F16C=ON -DGGML_BMI2=ON -DGGML_OPENMP=OFF \
      -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_SERVER=ON \
      "-DCMAKE_C_FLAGS=-ffile-prefix-map=/src=." "-DCMAKE_CXX_FLAGS=-ffile-prefix-map=/src=." \
 && cmake --build build --target llama-server -j"$(nproc)" \
 && strip --strip-all build/bin/llama-server
FROM scratch AS llama
COPY --from=llama-build /src/build/bin/llama-server /usr/bin/llama-server

# ---------------------------------------------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS gateway-build
ARG GATEWAY_REL
WORKDIR /w
COPY . /w/
WORKDIR /w/${GATEWAY_REL}
# --locked: Cargo.lock decides every dependency version. No fake-tsm feature (it does not compile in release).
# remap-path-prefix keeps the build paths out of the binary; CARGO_INCREMENTAL=0 keeps the output stable.
RUN CARGO_INCREMENTAL=0 RUSTFLAGS="--remap-path-prefix=/w=. --remap-path-prefix=/usr/local/cargo=cargo" \
    cargo build --release --locked --bin trust-gateway \
 && strip --strip-all target/release/trust-gateway
FROM scratch AS gateway
ARG GATEWAY_REL
COPY --from=gateway-build /w/${GATEWAY_REL}/target/release/trust-gateway /usr/bin/trust-gateway

# ---------------------------------------------------------------------------------------------------------------
FROM base AS mkosi
ARG MKOSI_REPO
ARG MKOSI_COMMIT
# What mkosi calls to build a Debian disk image with a UKI and dm-verity: debootstrap, systemd-repart (systemd),
# python3-cryptography is sev-snp-measure's only dependency (measure.sh installs the tool itself, hash-checked).
# ukify (systemd-ukify), veritysetup (cryptsetup-bin), mkfs.erofs/squashfs, mtools for the ESP, binutils for objcopy.
RUN apt-get install -y --no-install-recommends \
      git python3 python3-pip python3-venv python3-setuptools python3-wheel python3-cryptography debootstrap apt dpkg-dev gnupg \
      systemd systemd-ukify systemd-boot-efi systemd-container cryptsetup-bin dosfstools mtools e2fsprogs \
      erofs-utils squashfs-tools binutils bubblewrap kmod fdisk xz-utils zstd gzip tar ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
# mkosi from its pinned commit (not from PyPI's latest).
RUN git clone --quiet "$MKOSI_REPO" /opt/mkosi && git -C /opt/mkosi checkout --quiet "$MKOSI_COMMIT" \
 && ln -s /opt/mkosi/bin/mkosi /usr/local/bin/mkosi
WORKDIR /image
ENTRYPOINT ["mkosi"]
