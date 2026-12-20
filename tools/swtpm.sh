#!/usr/bin/env bash
# A software TPM 2.0 (swtpm) for a machine that has no TPM, or for tests that should not touch the real one.
#
#   tools/swtpm.sh start <dir>    start a swtpm whose state is in <dir> (made if it is not there; kept if it is),
#                                 and print the PQC_TPM_TCTI value that reaches it (swtpm:host=127.0.0.1,port=N)
#   tools/swtpm.sh stop <dir>     stop the swtpm started in <dir>; its state stays
#   tools/swtpm.sh run <command>  start one in a fresh folder, run the command with PQC_TPM_TCTI set, stop it,
#                                 remove the folder, and exit with the command's status (how make tests)
#
# The key store's KEKs (docs/key-store.md) are kept in the TPM's NV memory, so a swtpm's state folder holds
# them: keep it for as long as the store. A swtpm protects nothing a real TPM would: its state is a file. It is how to run, and
# test, the Linux key store on a machine with no TPM, such as a Raspberry Pi; see docs/key-store.md.
#
# A program reads PQC_TPM_TCTI only when it was built to: tools/build_app.sh with PQC_TPM_TCTI_FROM_ENV=1, as the
# Makefile builds the tests. A program built without it uses the machine's TPM and never this one.
set -euo pipefail

die() { echo "swtpm.sh: $*" >&2; exit 1; }

# Two free ports in a row: the swtpm TCTI reaches the control channel at the server's port + 1.
free_ports() {
    python3 -I -c 'import random, socket
for _ in range(200):
    p = random.randrange(20000, 60000, 2)
    try:
        for q in (p, p + 1):
            s = socket.socket(); s.bind(("127.0.0.1", q)); s.close()
    except OSError:
        continue
    print(p); break'
}

start() {
    local dir="$1"
    command -v swtpm > /dev/null || die "swtpm is not installed (Debian and Ubuntu: apt install swtpm swtpm-tools)"
    mkdir -p "$dir/state"
    chmod 700 "$dir" "$dir/state"
    if [ -f "$dir/pid" ] && kill -0 "$(cat "$dir/pid")" 2> /dev/null; then
        die "a swtpm is already running on $dir (pid $(cat "$dir/pid")): stop it first"
    fi
    local port ctrl
    port="$(free_ports)"
    [ -n "$port" ] || die "no two free ports in a row"
    ctrl=$((port + 1))
    swtpm socket --tpm2 --tpmstate dir="$dir/state" \
        --server type=tcp,port="$port",bindaddr=127.0.0.1 --ctrl type=tcp,port="$ctrl",bindaddr=127.0.0.1 \
        --flags not-need-init,startup-clear --pid file="$dir/pid" --log file="$dir/log" --daemon
    # Wait until it accepts connections.
    for _ in $(seq 1 50); do
        if python3 -I -c "import socket,sys; socket.create_connection(('127.0.0.1', $port), 0.2).close()" 2> /dev/null; then
            echo "swtpm:host=127.0.0.1,port=$port"
            return 0
        fi
        sleep 0.1
    done
    die "swtpm did not start (see $dir/log)"
}

stop() {
    local dir="$1"
    if [ -f "$dir/pid" ]; then
        kill "$(cat "$dir/pid")" 2> /dev/null || true
        rm -f "$dir/pid"
    fi
}

case "${1:-}" in
    start) [ $# -eq 2 ] || die "usage: start <dir>"; start "$2" ;;
    stop) [ $# -eq 2 ] || die "usage: stop <dir>"; stop "$2" ;;
    run)
        shift
        [ $# -ge 1 ] || die "usage: run <command>"
        dir="$(mktemp -d "${TMPDIR:-/tmp}/pqc_swtpm.XXXXXX")"
        tcti="$(start "$dir")"
        set +e
        PQC_TPM_TCTI="$tcti" "$@"
        status=$?
        set -e
        stop "$dir"
        rm -rf "$dir"
        exit $status
        ;;
    *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
