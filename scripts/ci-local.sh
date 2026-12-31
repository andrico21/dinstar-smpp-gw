#!/usr/bin/env bash
# scripts/ci-local.sh - local-first CI (plan §R17.1).
#
# Modes:
#   --quick      legs 1-6 and 8 only (default)
#   --ci         all legs; a missing optional tool is FAIL, not SKIP
#   --container  all legs plus leg 16 (scripts/container-smoke.sh)
#
# --ci and --container can be combined: all legs, leg 16 and no SKIP for a
# missing tool.
#
# Each leg writes target/ci-local/<leg>.log. The script prints at most one
# screen: one PASS|FAIL|SKIP <leg> (<secs>s) line per leg plus the failing
# log's tail (20 lines) for the first failure, and exits non-zero on any
# FAIL.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

MODE="quick"
CONTAINER=0
for arg in "$@"; do
    case "${arg}" in
        --quick) ;;
        --ci) MODE="ci" ;;
        --container) CONTAINER=1 ;;
        *) echo "usage: $0 [--quick] [--ci] [--container]" >&2; exit 2 ;;
    esac
done
if [ "${CONTAINER}" = "1" ] && [ "${MODE}" = "quick" ]; then
    MODE="container"
fi

# shellcheck source=scripts/toolchains.env
source "${ROOT}/scripts/toolchains.env"

LOG_DIR="${ROOT}/target/ci-local"
mkdir -p "${LOG_DIR}"

declare -a LEG_NAMES=()
declare -a LEG_CMDS=()

add_leg() {
    LEG_NAMES+=("$1")
    LEG_CMDS+=("$2")
}

# shellcheck disable=SC2317  # called via eval inside a subshell
have() { command -v "$1" >/dev/null 2>&1; }

# shellcheck disable=SC2317
tool_or_fail() {
    # tool_or_fail <bin>: SKIP (exit 42, or FAIL with --ci) when missing.
    if have "$1"; then
        return 0
    fi
    echo "required tool missing: $1"
    if [ "${MODE}" = "quick" ]; then
        exit 42
    fi
    exit 1
}

NIGHTLY_INSTALLED=0
rustup toolchain list 2>/dev/null | grep -q "^${FMT_NIGHTLY}-" && NIGHTLY_INSTALLED=1

# Leg 1: typos
add_leg "typos" 'tool_or_fail typos; typos'

# Leg 2: taplo fmt --check + taplo lint
add_leg "taplo" 'tool_or_fail taplo; taplo fmt --check . && taplo lint .'

# Leg 3: cargo fmt --all --check (stable) + nightly fmt when installed
add_leg "fmt" 'cargo fmt --all --check && {
    if [ "${NIGHTLY_INSTALLED}" = "1" ]; then
        cargo +"${FMT_NIGHTLY}" fmt --all --check
    elif [ "${MODE}" != "quick" ]; then
        echo "nightly toolchain missing: ${FMT_NIGHTLY}"
        exit 1
    fi
}'

# Leg 4: lint policy
add_leg "lint-policy" 'cargo xtask lint-policy'

# Leg 5: cargo check with warnings denied
add_leg "check" 'CARGO_BUILD_WARNINGS=deny cargo check --workspace --all-targets --all-features --keep-going'

# Leg 6: clippy workspace + per library
add_leg "clippy" 'cargo clippy --workspace --all-targets --all-features -- -D warnings &&
for lib in crates/*/Cargo.toml; do
    pkg="$(grep -m1 "^name = " "${lib}" | cut -d\" -f2)"
    cargo clippy -p "${pkg}" --all-targets -- -D warnings || exit 1
done'

# Leg 8: nextest + doc tests (--no-tests: skeletons carry no tests yet)
add_leg "nextest" 'tool_or_fail cargo-nextest; cargo nextest run --workspace --all-features --no-tests=pass &&
cargo test --workspace --doc --all-features'

if [ "${MODE}" != "quick" ]; then
    # Leg 7: rustdoc
    add_leg "rustdoc" 'RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features'

    # Leg 9: machete
add_leg "machete" 'tool_or_fail cargo-machete; cargo machete crates'

    # Leg 10: cargo deny
add_leg "deny" 'tool_or_fail cargo-deny; cargo deny check'

    # Leg 11: cargo audit
# cargo-audit 0.23 wants ~/.cargo/advisory-db to BE a git clone, but
# cargo-deny 0.22 stores its clone there as advisory-db-<hash>/ subdirs, so
# cargo-audit refuses to init the non-empty directory. A separate db path
# keeps both tools on the guideline defaults.
add_leg "audit" 'tool_or_fail cargo-audit; cargo audit -d ~/.cargo/advisory-db-cargo-audit'

    # Leg 12: cargo vet
add_leg "vet" 'tool_or_fail cargo-vet; cargo vet --locked'

    # Leg 13: gitleaks
add_leg "gitleaks" 'tool_or_fail gitleaks; gitleaks detect --no-banner --redact'

    # Leg 14: zizmor + actionlint (SKIP when no .github)
    add_leg "workflows" 'if [ ! -d .github ]; then exit 42; fi
tool_or_fail zizmor
tool_or_fail actionlint
zizmor .github/workflows && actionlint'

    # Leg 15: fuzz build check
    add_leg "fuzz" 'if [ ! -d fuzz ]; then exit 42; fi
if [ "${NIGHTLY_INSTALLED}" != "1" ]; then
    if [ "${MODE}" = "ci" ]; then echo "nightly missing: ${FUZZ_NIGHTLY}"; exit 1; fi
    exit 42
fi
tool_or_fail cargo-fuzz
cargo +"${FUZZ_NIGHTLY}" fuzz build'
fi

if [ "${CONTAINER}" = "1" ]; then
    # Leg 16: container smoke
    add_leg "container" 'scripts/container-smoke.sh'
fi

# Run the legs.
declare -a RESULTS=()
FIRST_FAIL_LOG=""
OVERALL=0

for i in "${!LEG_NAMES[@]}"; do
    leg="${LEG_NAMES[$i]}"
    log="${LOG_DIR}/${leg}.log"
    start=$(date +%s)
    set +e
    (
        eval "${LEG_CMDS[$i]}"
    ) >"${log}" 2>&1
    rc=$?
    set -e
    end=$(date +%s)
    secs=$((end - start))
    if [ "${rc}" = "0" ]; then
        RESULTS+=("PASS ${leg} (${secs}s)")
    elif [ "${rc}" = "42" ]; then
        RESULTS+=("SKIP ${leg} (${secs}s)")
    else
        RESULTS+=("FAIL ${leg} (${secs}s)")
        OVERALL=1
        if [ -z "${FIRST_FAIL_LOG}" ]; then
            FIRST_FAIL_LOG="${log}"
        fi
    fi
done

printf '%s\n' "${RESULTS[@]}"
if [ -n "${FIRST_FAIL_LOG}" ]; then
    echo "--- tail of ${FIRST_FAIL_LOG#"$ROOT"/}"
    tail -20 "${FIRST_FAIL_LOG}"
fi
exit "${OVERALL}"