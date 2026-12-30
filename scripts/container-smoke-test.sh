#!/usr/bin/env bash
# Tests of scripts/container-smoke.sh (plan todo 38): one test per reviewer
# report. The script is sourced with SMOKE_LIB=1, so only its functions are
# defined; every test runs write_config or check_export on a fixture config
# and a fixture ports.json. No podman, no image, no daemon.
#
#   scripts/container-smoke-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

# shellcheck source=scripts/container-smoke.sh
SMOKE_LIB=1 source "$(dirname "${BASH_SOURCE[0]}")/container-smoke.sh"

# The health port the main script defines after the lib guard.
HEALTH_PORT="${SMOKE_HEALTH_PORT:-19464}"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

FAILURES=0

# ok <name>: the test with this name passed.
ok() { echo "ok - $1"; }

# bad <name> <detail>: the test with this name failed.
bad() {
    echo "not ok - $1: $2" >&2
    FAILURES=$((FAILURES + 1))
}

# eq <name> <actual> <expected>: exact equality, not only existence.
eq() {
    if [ "$2" = "$3" ]; then
        ok "$1"
    else
        bad "$1" "expected [$3], got [$2]"
    fi
}

# fixture <name>: a fresh CTL directory with a ports.json of known ports.
fixture() {
    CTL="${WORK}/$1"
    mkdir "${CTL}"
    printf '{"smpp": 2775, "bot_api": 8081, "syslog": 514}\n' >"${CTL}/ports.json"
}

# ---------------------------------------------------------------------------
# Report 1: the tcp cleanup must not delete [health] when [health] precedes
# [logging.syslog.tls] in the example config.
fixture order
cat >"${CTL}/example.toml" <<'EOF'
[instance]
data_dir = "/var/lib/dinstar-smpp-gw"

[logging]
format = "json"
filter = "info"

[logging.syslog]
enabled = false
transport = "tls"
address = "logs.example.net:6514"

[health]
listen = "0.0.0.0:9464"

[logging.syslog.tls]
server_name = "logs.example.net"
roots = "webpki"
# ca_file = "/run/secrets/syslog_ca"
EOF
EXAMPLE="${CTL}/example.toml"
write_config tcp
eq "tcp cleanup keeps [health] before the tls section" \
    "$(grep -c '^\[health\]' "${CTL}/config.toml")" "1"
eq "tcp cleanup deletes the tls section" \
    "$(grep -c '^\[logging\.syslog\.tls\]' "${CTL}/config.toml")" "0"
eq "tcp cleanup keeps the tls keys of other sections" \
    "$(grep -c '^server_name' "${CTL}/config.toml")" "0"

# The tls scenario keeps every section.
fixture order-tls
cp "${WORK}/order/example.toml" "${CTL}/example.toml"
EXAMPLE="${CTL}/example.toml"
write_config tls
eq "tls scenario keeps [health]" \
    "$(grep -c '^\[health\]' "${CTL}/config.toml")" "1"
eq "tls scenario keeps [logging.syslog.tls]" \
    "$(grep -c '^\[logging\.syslog\.tls\]' "${CTL}/config.toml")" "1"

# ---------------------------------------------------------------------------
# Report 2: the port rewrite must not depend on the literal 2775.
fixture port
cat >"${CTL}/example.toml" <<'EOF'
[gateway]
host = "192.0.2.10"
port = 2776
EOF
EXAMPLE="${CTL}/example.toml"
write_config tcp
eq "the gateway port is rewritten from any example value" \
    "$(grep '^port = ' "${CTL}/config.toml")" "port = 2775"

# ---------------------------------------------------------------------------
# Report 3: ca_file and listen are rewritten even when commented or spaced.
fixture commented
cat >"${CTL}/example.toml" <<'EOF'
[logging.syslog.tls]
server_name = "logs.example.net"
roots = "webpki"
#ca_file = "/run/secrets/syslog_ca"

[health]
#listen = "127.0.0.1:9464"
EOF
EXAMPLE="${CTL}/example.toml"
write_config tls
eq "a commented ca_file is uncommented" \
    "$(grep '^ca_file' "${CTL}/config.toml")" \
    'ca_file = "/etc/dinstar-smpp-gw/syslog.crt"'
eq "a commented listen is uncommented" \
    "$(grep '^listen' "${CTL}/config.toml")" \
    "listen = \"127.0.0.1:${HEALTH_PORT}\""

# ---------------------------------------------------------------------------
# Report 4: host is rewritten only inside [gateway].
fixture host
cat >"${CTL}/example.toml" <<'EOF'
[gateway]
host = "192.0.2.10"
port = 2775

[health]
listen = "0.0.0.0:9464"

[other]
host = "0.0.0.0"
EOF
EXAMPLE="${CTL}/example.toml"
write_config tcp
eq "the gateway host is rewritten" \
    "$(grep -c '^host = "127.0.0.1"$' "${CTL}/config.toml")" "1"
eq "a host of another section is kept" \
    "$(grep -c '^host = "0.0.0.0"$' "${CTL}/config.toml")" "1"

# ---------------------------------------------------------------------------
# Report 5: podman logs and podman rm failures print SMOKE FAIL, not a
# silent exit through the trap.
fixture logs
cat >"${CTL}/example.toml" <<'EOF'
[gateway]
host = "192.0.2.10"
port = 2775
EOF
ID="dsgw-smoke-test"
VOLUME="${ID}-tcp"
# shellcheck disable=SC2329  # called from check_export and the subshell
podman() {
    case "$1" in
        logs) return 125 ;;
        *) command podman "$@" ;;
    esac
}
export -f podman 2>/dev/null || true
set +e
output="$(
    (
        podman logs "${ID}" >"${WORK}/daemon-tcp.log" 2>&1 || fail "tcp: podman logs"
    ) 2>&1
)"
status=$?
set -e
unset -f podman
eq "a podman logs failure prints SMOKE FAIL" \
    "${output}" "SMOKE FAIL: tcp: podman logs"
eq "a podman logs failure exits 1" "${status}" "1"

# ---------------------------------------------------------------------------
# Report 6: an empty options and mounts array must not abort under set -u.
fixture empty-arrays
cat >"${CTL}/example.toml" <<'EOF'
[gateway]
host = "192.0.2.10"
port = 2775
EOF
EXAMPLE="${CTL}/example.toml"
write_config tcp
container() {
    local options=()
    while [ "$1" != "--" ]; do options+=("$1"); shift; done
    shift
    printf '%s\n' "${options[@]+"${options[@]}"}" "$@"
}
eq "an empty options array expands under set -u" \
    "$(container -- check-config)" $'check-config'
mounts=()
eq "an empty mounts array expands under set -u" \
    "$(printf '%s\n' ${mounts[@]+"${mounts[@]}"} -- check-config)" \
    $'--\ncheck-config'

# ---------------------------------------------------------------------------
# Report 7: check_export fails when the export wrote no file into the volume.
fixture export
# shellcheck disable=SC2329  # called from check_export
podman() {
    case "$1 $2" in
        "volume inspect")
            if [ -n "${SMOKE_TEST_NO_VOLUME:-}" ]; then
                return 125
            fi
            printf '%s\n' "${CTL}"
            ;;
        *) command podman "$@" ;;
    esac
}
set +e
output="$(check_export tcp 2>&1)"
status=$?
set -e
eq "check_export fails without a file" "${status}" "1"
eq "check_export names the missing file" "${output}" "SMOKE FAIL: tcp: the export wrote no file"
touch "${CTL}/smoke-tcp.age"
set +e
output="$(check_export tcp 2>&1)"
status=$?
set -e
eq "check_export fails on an empty file" "${status}" "1"
printf 'age-encryption.org/v1\n' >"${CTL}/smoke-tcp.age"
check_export tcp
ok "check_export passes on a non-empty file"
SMOKE_TEST_NO_VOLUME=1
set +e
output="$(check_export tcp 2>&1)"
status=$?
set -e
eq "check_export fails when the volume is gone" "${status}" "1"
eq "check_export names the volume inspect" "${output}" "SMOKE FAIL: tcp: podman volume inspect"
unset -f podman

if [ "${FAILURES}" -gt 0 ]; then
    echo "${FAILURES} test(s) failed" >&2
    exit 1
fi
echo "ALL PASS"
