#!/usr/bin/env bash
# scripts/install-tools.sh - gate tools at their pinned versions (plan §R3.8).
#
# Idempotent: a tool already installed at the right version is skipped, so
# re-runs are fast. Cargo tools install with `cargo install --locked`;
# actionlint and gitleaks are downloaded from GitHub releases into
# ~/.local/bin with a sha256 check against the release checksums file.
#
#   scripts/install-tools.sh                  all tools
#   scripts/install-tools.sh --release-only   actionlint and gitleaks only

set -euo pipefail

RELEASE_ONLY=0
case "${1:-}" in
    "") ;;
    --release-only) RELEASE_ONLY=1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
esac

LOCAL_BIN="${HOME}/.local/bin"
mkdir -p "${LOCAL_BIN}"

# <kind> <binary> <crate> <version>. kind "sub" marks cargo subcommands whose
# `--version` needs the `cargo <sub>` form (cargo-llvm-cov, cargo-mutants,
# cargo-hack, cargo-auditable, cargo-cyclonedx, cargo-fuzz).
CARGO_TOOLS=(
    "cargo cargo-deny cargo-deny 0.22.3"
    "cargo cargo-audit cargo-audit 0.23.0"
    "cargo cargo-vet cargo-vet 0.10.5"
    "cargo cargo-nextest cargo-nextest 0.9.154"
    "cargo cargo-machete cargo-machete 0.10.1"
    "sub cargo-llvm-cov cargo-llvm-cov 0.9.4"
    "sub cargo-mutants cargo-mutants 27.1.0"
    "cargo cargo-semver-checks cargo-semver-checks 0.52.0"
    "sub cargo-hack cargo-hack 0.6.48"
    "sub cargo-auditable cargo-auditable 0.7.8"
    "sub cargo-cyclonedx cargo-cyclonedx 0.5.10"
    "cargo typos typos-cli 1.53.0"
    "cargo taplo taplo-cli 0.10.0"
    "sub cargo-fuzz cargo-fuzz 0.13.2"
    "cargo zizmor zizmor 1.33.1"
)

# <binary> <repo> <tag> <arch-suffix> (asset: <bin>_<ver>_<arch>.tar.gz)
RELEASE_TOOLS=(
    "actionlint rhysd/actionlint v1.7.12 amd64"
    "gitleaks gitleaks/gitleaks v8.30.1 x64"
)

installed_version() {
    # Prints the first x.y.z found in the binary's version output, or "".
    local bin=$1
    command -v "${bin}" >/dev/null 2>&1 || return 0
    "${bin}" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true
}

cargo_sub_version() {
    # cargo-mutants / cargo-fuzz reject a bare `--version`.
    local bin=$1
    command -v "${bin}" >/dev/null 2>&1 || return 0
    "cargo" "${bin#cargo-}" --version 2>/dev/null \
        | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true
}

installed_crate_version() {
    # `cargo install --list` records "<crate> v<version>:"; the most reliable
    # check across tools whose --version output is inconsistent.
    cargo install --list 2>/dev/null \
        | grep -E "^${1} v${2}:" >/dev/null && echo "${2}" || true
}

for entry in "${CARGO_TOOLS[@]}"; do
    if [ "${RELEASE_ONLY}" = 1 ]; then break; fi
    read -r kind bin crate version <<<"${entry}"
    current="$(installed_crate_version "${crate}" "${version}")"
    if [ -z "${current}" ] && [ "${kind}" = "sub" ]; then
        current="$(cargo_sub_version "${bin}")"
    fi
    if [ "${current}" = "${version}" ]; then
        echo "SKIP ${bin} ${version} (already installed)"
        continue
    fi
    echo "INSTALL ${crate}@${version}"
    cargo install --locked "${crate}@${version}"
done

arch="$(uname -m)"
case "${arch}" in
    x86_64) suffix_amd64=amd64; suffix_x64=x64 ;;
    aarch64) suffix_amd64=arm64; suffix_x64=arm64 ;;
    *) echo "unsupported arch: ${arch}" >&2; exit 1 ;;
esac

for entry in "${RELEASE_TOOLS[@]}"; do
    read -r bin repo tag arch_key <<<"${entry}"
    case "${arch_key}" in
        amd64) arch_suffix="${suffix_amd64}" ;;
        x64) arch_suffix="${suffix_x64}" ;;
    esac
    version="${tag#v}"
    target="${LOCAL_BIN}/${bin}"
    if [ -x "${target}" ]; then
        current="$("${target}" --version 2>/dev/null \
            | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
        if [ "${current}" = "${version}" ]; then
            echo "SKIP ${bin} ${version} (already installed)"
            continue
        fi
    fi
    echo "INSTALL ${bin} ${version} (github release)"
    base="https://github.com/${repo}/releases/download/${tag}"
    asset="${bin}_${version}_linux_${arch_suffix}.tar.gz"
    checksums="${bin}_${version}_checksums.txt"
    work="$(mktemp -d)"
    trap 'rm -rf "${work}"' EXIT
    curl -fsSL -o "${work}/${asset}" "${base}/${asset}"
    curl -fsSL -o "${work}/${checksums}" "${base}/${checksums}"
    (cd "${work}" && grep " ${asset}\$" "${checksums}" | sha256sum -c -)
    tar -xzf "${work}/${asset}" -C "${work}"
    install -m 0755 "${work}/${bin}" "${target}"
done

echo "install-tools: done"