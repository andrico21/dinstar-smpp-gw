#!/usr/bin/env bash
# Smoke test of the production image (plan todo 38, section R16.2): the real
# container against the fakes of dsgw-testkit, locked down as in production.
#
#   scripts/container-smoke.sh             build the image, then test it
#   SMOKE_IMAGE=<image> scripts/container-smoke.sh    test this image
#   SMOKE_SECCOMP=<file> ...               another profile than deploy/seccomp.json
#
# Everything is local: the gateway, the Bot API and the syslog server are
# fakes on loopback, and every secret is made up here.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

ID="dsgw-smoke-$$"
SECCOMP="${SMOKE_SECCOMP:-${ROOT}/deploy/seccomp.json}"
# The example config the script rewrites; a test may point it elsewhere.
EXAMPLE="${SMOKE_EXAMPLE:-${ROOT}/deploy/config.example.toml}"
IMAGE="${SMOKE_IMAGE:-}"
WORK="$(mktemp -d)"
FAKES_PID=""
BUILT=""
SECRETS=(smpp_password telegram_bot_token storage_keys)
# The public half of a throwaway key: the export only has to encrypt.
RECIPIENT="$(cat scripts/smoke-recipient.txt)"

cleanup() {
    local status=$?
    if [ -n "${FAKES_PID}" ]; then kill "${FAKES_PID}" 2>/dev/null || true; fi
    podman rm --force --time 0 --ignore "${ID}" >/dev/null 2>&1 || true
    podman volume rm --force "${ID}-tcp" "${ID}-tls" >/dev/null 2>&1 || true
    for name in "${SECRETS[@]}"; do
        podman secret rm "${ID}-${name}" >/dev/null 2>&1 || true
    done
    if [ -n "${BUILT}" ]; then podman rmi "${BUILT}" >/dev/null 2>&1 || true; fi
    rm -rf "${WORK}"
    exit "${status}"
}
trap cleanup EXIT

fail() {
    echo "SMOKE FAIL: $1" >&2
    for log in "${WORK}"/*.log; do
        [ -s "${log}" ] || continue
        echo "--- ${log##*/}" >&2
        tail -n 15 "${log}" >&2
    done
    exit 1
}

# running: whether the daemon container runs; true before it was started.
running() {
    local state
    state="$(podman inspect --format '{{.State.Status}}' "${ID}" 2>/dev/null)" || return 0
    [ "${state}" != exited ]
}

# wait_file <file>: until dsgw-fakes has written it, at most 70 s.
wait_file() {
    local end=$((SECONDS + 70))
    while [ "${SECONDS}" -lt "${end}" ]; do
        if [ -e "${CTL}/$1" ]; then return 0; fi
        kill -0 "${FAKES_PID}" 2>/dev/null || return 1
        running || return 1
        sleep 0.1
    done
    return 1
}

# container <podman run options...> -- <arguments of the binary...>
container() {
    local options=()
    while [ "$1" != "--" ]; do options+=("$1"); shift; done
    shift
    podman run --network host --read-only --cap-drop=all \
        --security-opt no-new-privileges --security-opt "seccomp=${SECCOMP}" \
        --volume "${VOLUME}:/var/lib/dinstar-smpp-gw:Z,U" \
        --volume "${CTL}/config.toml:/etc/dinstar-smpp-gw/config.toml:ro,Z" \
        --secret "${ID}-smpp_password,target=/run/secrets/dsgw_smpp_password,uid=65532,gid=65532,mode=0400" \
        --secret "${ID}-telegram_bot_token,target=/run/secrets/dsgw_telegram_bot_token,uid=65532,gid=65532,mode=0400" \
        --secret "${ID}-storage_keys,target=/run/secrets/dsgw_storage_keys,uid=65532,gid=65532,mode=0400" \
        ${options[@]+"${options[@]}"} "${IMAGE}" "$@"
}

port() { jq -er ".$1" "${CTL}/ports.json"; }

# check_export <tcp|tls>: the export wrote a non-empty file into the volume.
check_export() {
    local mount
    mount="$(podman volume inspect --format '{{.Mountpoint}}' "${VOLUME}")" ||
        fail "$1: podman volume inspect"
    [ -s "${mount}/smoke-$1.age" ] || fail "$1: the export wrote no file"
}

# write_config <tcp|tls>: the example config, pointed at the fakes.
write_config() {
    # host and port are rewritten only inside [gateway]: every other
    # section may carry a host or a port of its own.
    awk -v smpp_port="$(port smpp)" '
        /^\[/ { gateway = ($0 == "[gateway]"); print; next }
        gateway && /^host = / { print "host = \"127.0.0.1\""; next }
        gateway && /^port = / { print "port = " smpp_port; next }
        { print }
    ' "${EXAMPLE}" |
        sed -e "s|^api_base_url = .*|api_base_url = \"http://127.0.0.1:$(port bot_api)\"|" \
        -e 's|^landlock = .*|landlock = "required"|' \
        -e 's|^poll_timeout = .*|poll_timeout = "5s"|' \
        -e "s|age1pq\.\.\.|${RECIPIENT}|" \
        -e '/^\[logging\.syslog\]/,/^\[logging\.syslog\.tls\]/{s|^enabled = .*|enabled = true|;s|^transport = .*|transport = "'"$1"'"|;s|^address = .*|address = "localhost:'"$(port syslog)"'"|}' \
        -e 's|^server_name = .*|server_name = "localhost"|' \
        -e 's|^roots = .*|roots = "file"|' \
        -e 's|^#\?[[:space:]]*ca_file = .*|ca_file = "/etc/dinstar-smpp-gw/syslog.crt"|' \
        -e "s|^#\?[[:space:]]*listen = .*|listen = \"127.0.0.1:${HEALTH_PORT}\"|" \
        >"${CTL}/config.toml"
    if [ "$1" = "tcp" ]; then
        # The tls section goes up to the next section header, wherever that
        # is: a range to [health] would run to EOF when [health] precedes it.
        awk '
            /^\[logging\.syslog\.tls\]/ { skip = 1; next }
            skip && /^\[/ { skip = 0 }
            !skip
        ' "${CTL}/config.toml" >"${CTL}/config.toml.new"
        mv "${CTL}/config.toml.new" "${CTL}/config.toml"
    fi
    chmod 0644 "${CTL}/config.toml"
}

# scenario <tcp|tls>: the whole life of one daemon.
scenario() {
    CTL="${WORK}/$1"
    # A volume of its own: the daemon shows the same SMS only once.
    VOLUME="${ID}-$1"
    mkdir "${CTL}"
    local mounts=()
    if [ "$1" = "tls" ]; then
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -days 2 -subj /CN=smoke -addext basicConstraints=critical,CA:FALSE \
            -addext subjectAltName=DNS:localhost \
            -keyout "${CTL}/syslog.key" -out "${CTL}/syslog.crt" 2>/dev/null
        chmod 0644 "${CTL}/syslog.crt"
        mounts=(--volume "${CTL}/syslog.crt:/etc/dinstar-smpp-gw/syslog.crt:ro,Z")
    fi
    "${FAKES}" "${CTL}" >"${WORK}/fakes-$1.log" 2>&1 &
    FAKES_PID=$!
    wait_file ports.json || fail "$1: the fakes did not start"
    write_config "$1"
    # The JSON form: a plain string would be run by /bin/sh, which the image
    # does not have.
    container --detach --name "${ID}" --user 65532:65532 ${mounts[@]+"${mounts[@]}"} \
        --health-cmd "[\"/usr/local/bin/dinstar-smpp-gw\",\"healthcheck\",\"--port\",\"${HEALTH_PORT}\"]" \
        --health-interval disable -- run >/dev/null

    if ! wait_file want-debug; then
        podman logs "${ID}" >"${WORK}/daemon-$1.log" 2>&1 || true
        fail "$1: the scenario before SIGHUP"
    fi
    # In place: the container sees this file, not a new one of the same name.
    sed 's|^filter = "info"|filter = "debug"|' "${CTL}/config.toml" >"${CTL}/new.toml"
    cat "${CTL}/new.toml" >"${CTL}/config.toml"
    podman kill --signal HUP "${ID}" >/dev/null
    if ! wait_file want-stop; then
        podman logs "${ID}" >"${WORK}/daemon-$1.log" 2>&1 || true
        fail "$1: the scenario after SIGHUP"
    fi

    podman healthcheck run "${ID}" || fail "$1: podman healthcheck run"
    container --rm --user 65532:65532 ${mounts[@]+"${mounts[@]}"} -- healthcheck --port "${HEALTH_PORT}" \
        >"${WORK}/healthcheck-$1.log" 2>&1 || fail "$1: the healthcheck subcommand"
    podman stop --time 40 "${ID}" >/dev/null
    podman logs "${ID}" >"${WORK}/daemon-$1.log" 2>&1 || fail "$1: podman logs"
    [ "$(podman inspect --format '{{.State.ExitCode}}' "${ID}")" = 0 ] ||
        fail "$1: the daemon did not stop with exit 0"
    wait "${FAKES_PID}" || fail "$1: the fakes"
    FAKES_PID=""
    podman rm "${ID}" >/dev/null || fail "$1: podman rm"

    container --rm --user 65532:65532 ${mounts[@]+"${mounts[@]}"} -- check-config \
        >"${WORK}/check-config-$1.log" 2>&1 || fail "$1: check-config"
    container --rm --user 65532:65532 ${mounts[@]+"${mounts[@]}"} -- export \
        --out "/var/lib/dinstar-smpp-gw/smoke-$1.age" \
        >"${WORK}/export-$1.log" 2>&1 || fail "$1: export"
    check_export "$1"
    if grep -hE 'Operation not permitted|EPERM|SIGSYS|Bad system call' "${WORK}"/*-"$1".log; then
        fail "$1: a system call was refused"
    fi
    echo "smoke: $1 passed"
}

# SMOKE_LIB=1: define the functions only, for scripts/container-smoke-test.sh.
if [ "${SMOKE_LIB:-0}" = 1 ]; then
    # shellcheck disable=SC2317  # the sourced case returns here
    return 0 2>/dev/null || exit 0
fi

if [ -z "${IMAGE}" ]; then
    IMAGE="localhost/${ID}:test"
    podman build -f deploy/Containerfile \
        --build-arg DSGW_GIT_SHA="$(git rev-parse --short=12 HEAD)" -t "${IMAGE}" .
    BUILT="${IMAGE}"
fi
cargo build --locked -p dsgw-testkit --bin dsgw-fakes
FAKES="${CARGO_TARGET_DIR:-${ROOT}/target}/debug/dsgw-fakes"
HEALTH_PORT="${SMOKE_HEALTH_PORT:-19464}"

printf 'smoke-%s' "$(openssl rand -hex 1)" | podman secret create "${ID}-smpp_password" - >/dev/null
printf '42:%s' "$(openssl rand -hex 16)" | podman secret create "${ID}-telegram_bot_token" - >/dev/null
printf '1 %s\n' "$(openssl rand -base64 32)" | podman secret create "${ID}-storage_keys" - >/dev/null

scenario tcp
scenario tls

status=0
container --rm --user 0 -- check-config >"${WORK}/root.log" 2>&1 || status=$?
[ "${status}" = 4 ] || fail "root: exit ${status} instead of 4"
grep -q 'refusing to run: running as root' "${WORK}/root.log" || fail "root: the message"

echo "SMOKE PASS"
