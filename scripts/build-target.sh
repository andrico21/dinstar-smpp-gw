#!/usr/bin/env bash
# scripts/build-target.sh - one release program for one Linux target.
#
#   scripts/build-target.sh <target> [folder]
#
# Writes dinstar-smpp-gw-<target>.tar.gz into the folder, dist/ by default. The
# build runs in containers on an x86_64 host with rootless Podman; the host
# needs podman and readelf, no toolchain. Every image is pinned by digest.
#
# The musl programs are static and run on any Linux of that processor. The gnu
# programs need glibc 2.36 or newer.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:?usage: scripts/build-target.sh <target> [folder]}"
OUT="${2:-${ROOT}/dist}"
RUST=1.101.0
# MIPS has no prebuilt standard library: a nightly compiler builds it. Newer
# nightlies link these targets as static PIE, which muslcc does not support.
MIPS_NIGHTLY=nightly-2026-10-03

ALPINE=docker.io/library/rust:1.101.0-alpine@sha256:8d4d01b8a90fa378730b35ca7a07c6dae02c95a3b4ca5e4905807206f26ae997
BOOKWORM=docker.io/library/rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19
CROSS_ARM64=docker.io/messense/rust-musl-cross@sha256:02e790506c5f15a533bc05b3af8719b16a8a2314480f6f0fdc0166432035d9b4
CROSS_ARMV7=docker.io/messense/rust-musl-cross@sha256:dd494898259cf6981f9832bfd4437ddfc8393605164b3c242e4efe8a6bc30dfb
MUSLCC_MIPS=docker.io/muslcc/x86_64@sha256:5023ed52b1afdaa854f81544c1c6592a7dd6a0ae7b6c59561b1deea706ee86a5
MUSLCC_MIPSEL=docker.io/muslcc/x86_64@sha256:ef600e089d5b65302f2038c85d74cac260d51529c1cf3fc6620b7f621a191c28

HARDEN="-C link-args=-Wl,-z,relro,-z,now,-z,noexecstack"
CARGO_ARGS=()
FLAGS="${HARDEN}"
LINKER=""
SETUP=":"
TOOLCHAIN="${RUST}"
STATIC=yes

# The rust-musl-cross images bring an older Rust, so the pinned one goes into a
# folder of its own.
CROSS_SETUP="export RUSTUP_HOME=/tmp/rustup
  rustup toolchain install ${RUST} --profile minimal --target ${TARGET}"

case "${TARGET}" in
x86_64-unknown-linux-musl)
    IMAGE="${ALPINE}" MACHINE="X86-64" DATA=little
    ;;
x86_64-unknown-linux-gnu)
    IMAGE="${BOOKWORM}" MACHINE="X86-64" DATA=little STATIC=no
    ;;
aarch64-unknown-linux-musl)
    IMAGE="${CROSS_ARM64}" MACHINE=AArch64 DATA=little
    LINKER=aarch64-unknown-linux-musl-gcc SETUP="${CROSS_SETUP}"
    FLAGS="${HARDEN} -C target-feature=+crt-static"
    ;;
armv7-unknown-linux-musleabihf)
    IMAGE="${CROSS_ARMV7}" MACHINE=ARM DATA=little
    LINKER=armv7-unknown-linux-musleabihf-gcc SETUP="${CROSS_SETUP}"
    FLAGS="${HARDEN} -C target-feature=+crt-static"
    ;;
armv7-unknown-linux-gnueabihf)
    IMAGE="${BOOKWORM}" MACHINE=ARM DATA=little STATIC=no
    LINKER=arm-linux-gnueabihf-gcc
    SETUP="apt-get update -q
  apt-get install -qy --no-install-recommends gcc-arm-linux-gnueabihf libc6-dev-armhf-cross
  rustup target add ${TARGET}"
    ;;
mips-unknown-linux-musl | mipsel-unknown-linux-musl)
    MACHINE=MIPS
    if [ "${TARGET}" = mips-unknown-linux-musl ]; then
        MUSLCC="${MUSLCC_MIPS}" TRIPLE=mips-linux-muslsf DATA=big
    else
        MUSLCC="${MUSLCC_MIPSEL}" TRIPLE=mipsel-linux-muslsf DATA=little
    fi
    # The compiler finds its parts relative to itself: the whole tree moves.
    IMAGE="localhost/dsgw-cross:${TRIPLE}"
    podman build --tag "${IMAGE}" --file - "${ROOT}/scripts" <<CONTAINERFILE
FROM ${MUSLCC} AS cross
FROM ${BOOKWORM}
COPY --from=cross /bin /opt/cross/bin
COPY --from=cross /lib /opt/cross/lib
COPY --from=cross /libexec /opt/cross/libexec
COPY --from=cross /include /opt/cross/include
COPY --from=cross /${TRIPLE} /opt/cross/${TRIPLE}
CONTAINERFILE
    TOOLCHAIN="${MIPS_NIGHTLY}"
    LINKER=/opt/cross/bin/gcc
    GCC="/opt/cross/lib/gcc/${TRIPLE}/11.2.1"
    SYSROOT="/opt/cross/${TRIPLE}"
    # The standard library links libunwind; here libgcc_eh has its functions.
    SETUP="rustup toolchain install ${MIPS_NIGHTLY} --profile minimal --component rust-src
  echo 'GROUP ( ${GCC}/libgcc_eh.a ${GCC}/libgcc.a )' > ${GCC}/libunwind.a
  export CFLAGS_${TARGET//-/_}=--sysroot=${SYSROOT}"
    FLAGS="${HARDEN} -C target-feature=+crt-static -C link-self-contained=no -C link-arg=--sysroot=${SYSROOT} -L native=${GCC} -L native=${SYSROOT}/lib"
    CARGO_ARGS=(-Z "build-std=std,panic_abort")
    ;;
*)
    echo "unknown target: ${TARGET}" >&2
    exit 2
    ;;
esac

UPPER="$(tr 'a-z-' 'A-Z_' <<< "${TARGET}")"
LOWER="${TARGET//-/_}"
ENVS=(--env "CARGO_TARGET_${UPPER}_RUSTFLAGS=${FLAGS}")
if [ -n "${LINKER}" ]; then
    ENVS+=(--env "CARGO_TARGET_${UPPER}_LINKER=${LINKER}" --env "CC_${LOWER}=${LINKER}"
        --env "AR_${LOWER}=${LINKER%gcc}ar")
fi

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
SHA="$(git -C "${ROOT}" rev-parse --short=12 HEAD)"

podman run --rm --volume "${ROOT}:/src:ro" --volume "${WORK}:/out" --workdir /src \
    --security-opt label=disable "${ENVS[@]}" --env "DSGW_GIT_SHA=${SHA}" \
    --env CARGO_TARGET_DIR=/build "${IMAGE}" sh -euc "
  ${SETUP}
  # Not through rustup: it would follow a toolchain file or a default.
  PATH=\"\$(dirname \"\$(rustup which --toolchain ${TOOLCHAIN} cargo)\"):\${PATH}\"
  DSGW_RUSTC_VERSION=\"\$(rustc --version)\" cargo build --release --locked \
    --target ${TARGET} ${CARGO_ARGS[*]} --package dinstar-smpp-gw
  cp /build/${TARGET}/release/dinstar-smpp-gw /out/"

# The file is for the right processor, and static where it has to be.
BIN="${WORK}/dinstar-smpp-gw"
# Into variables first: `grep -q` ends early, and pipefail counts that as an error.
HEADER="$(readelf --file-header "${BIN}")"
SEGMENTS="$(readelf --program-headers --wide "${BIN}")"
ARCH="$(readelf --arch-specific "${BIN}")"
fail() {
    echo "build-target: ${TARGET}: $1" >&2
    exit 1
}
grep -q "Machine:.*${MACHINE}" <<< "${HEADER}" || fail "wrong processor"
grep -q "Data:.*${DATA} endian" <<< "${HEADER}" || fail "wrong byte order"
if [ "${STATIC}" = yes ] && grep -q INTERP <<< "${SEGMENTS}"; then
    fail "the program is not static"
fi
if [ "${MACHINE}" = MIPS ] && ! grep -q "FP ABI: Soft float" <<< "${ARCH}"; then
    fail "the program does not use soft float"
fi

mkdir -p "${OUT}"
cp "${ROOT}/LICENSE-APACHE" "${ROOT}/LICENSE-MIT" "${ROOT}/deploy/config.example.toml" "${WORK}/"
tar --create --gzip --owner=0 --group=0 --file "${OUT}/dinstar-smpp-gw-${TARGET}.tar.gz" \
    --directory "${WORK}" dinstar-smpp-gw LICENSE-APACHE LICENSE-MIT config.example.toml
ls -l "${OUT}/dinstar-smpp-gw-${TARGET}.tar.gz"
