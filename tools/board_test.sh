#!/usr/bin/env bash
# Build one known-answer test for a board, run it on the attached board, and compare its output with
# the test's expected.py.
#
#   tools/board_test.sh <target> <test> [port]
#
#   target  STM32-L476RG_raw (the NUCLEO-L476RG, over its ST-LINK) or ESP32-S3_raw (over its USB-UART bridge)
#   test    a directory under tests/, such as hash_kat
#   port    the board's serial port; the default is the first port the Silica trial target lists
#
# The test and lib/, with the board pack's modules from boards/<target>/lib laid over it, are copied to build/board/<target>/<port>/ first, because a library module writes its
# build output beside its source (docs/needed-silica-changes.md, item 16) and the board output must not
# replace the host's. By default the image is loaded into RAM and nothing is written to the board's flash.
# BOARD_EXEC=flash (STM32-L476RG_raw only) builds a flash image and writes it into the board's flash, for a program
# too large for SRAM1. Every such run writes the flash once. The ESP32-S3 cannot yet run program code from flash.
#
# A test built against the hosted package (its silica.config names dist/hosted/) is built against a package for the
# board instead, with only the actors it uses: tools/package.py --target nucleo (with the Nucleo pack) or esp32.
#
# The compiler, image builder and runner come from the Silica repository beside this one (SILICA_ROOT,
# default ../silica). SILICA_BOARD_COMPILER overrides the compiler. BOARD_TIMEOUT is the run's limit in
# seconds (default 600). BOARD_BUILD_ONLY=1 builds the image and reports its size (text, data, bss), and needs no board.
#
# Exit status: 0 the output matched; 1 it did not, or the program failed; 2 usage or setup.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SILICA_ROOT="$(cd "${SILICA_ROOT:-$ROOT/../silica}" && pwd)"

[ $# -ge 2 ] || { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
target=$1 test=$2 port=${3:-}

conf="$SILICA_ROOT/trials/targets/$target.conf"
[ -f "$conf" ] || { echo "board_test: unknown target $target" >&2; exit 2; }
[ -d "$ROOT/tests/$test" ] || { echo "board_test: no test tests/$test" >&2; exit 2; }
# shellcheck disable=SC1090
. "$conf"
BOARD_TOOLS="$SILICA_ROOT/$TARGET_BOARD_DIR/tools"
PY="${BOARD_PYTHON:-$TARGET_PYTHON}"
COMPILER="${SILICA_BOARD_COMPILER:-$SILICA_ROOT/binaries/silica-compiler-$target}"
EXT="${TARGET_IMAGE_EXT:-bin}"
if [ -z "$port" ]; then
    port="${TARGET_PORTS:-$TARGET_PORT_DEFAULT}"
    port="${port%% *}"
fi
if [ "${BOARD_BUILD_ONLY:-0}" = 1 ]; then
    work="$ROOT/build/board/$target/build-only"
else
    [ -e "$port" ] || { echo "board_test: no board at $port" >&2; exit 2; }
    work="$ROOT/build/board/$target/$(basename "$port")"
fi
rm -rf "$work"
mkdir -p "$work/tests"
cp -R "$ROOT/lib" "$work/lib"
# A board's pack (boards/<target>/lib) holds its own versions of some modules; they replace the shared ones.
[ -d "$ROOT/boards/$target/lib" ] && cp -R "$ROOT/boards/$target/lib/" "$work/lib/"
# All of tests/: a test's expected.py may use another test's reference (aes_block_kat uses aes_gcm_kat's).
cp -R "$ROOT/tests/." "$work/tests/"
app="$work/tests/$test"

# The actor tests: a board package with the test's actors, in place of dist/hosted/.
if grep -q 'dist/hosted/' "$app/silica.config"; then
    case "$test" in
        actor_kat|actor_board_kat) actors=hasher ;;
        key_actor_kat) actors=kem ;;
        kem_actor_kat) actors=kem ;;
        signer_actor_kat) actors=signer ;;
        session_actor_kat|session_board_kat) actors=session ;;
        *) echo "board_test: no actor list for $test" >&2; exit 2 ;;
    esac
    case "$target" in STM32-L476RG_raw) pkg_target=nucleo ;; *) pkg_target=esp32 ;; esac
    python3 "$ROOT/tools/package.py" --target "$pkg_target" --actors "$actors" --out "$work/pkg" > /dev/null
    # The modules of Silica's standard library that the package needs (the key store's (:memory) carrier), copied
    # from Silica, then the package, in place of the dist/hosted/ lines.
    while IFS= read -r unit; do
        [ -n "$unit" ] || continue
        cp "$SILICA_ROOT/compiler/stdlib/$unit" "$work/pkg/$unit"
    done < "$work/pkg/stdlib.lines"
    awk -v stdlib="$work/pkg/stdlib.lines" -v pkg="$work/pkg/silica.config.lines" '
        /dist\/hosted\// { if (!done) { while ((getline m < stdlib) > 0) print "../../pkg/" m; while ((getline m < pkg) > 0) print "../../pkg/" m; done = 1 } next }
        { print }' "$app/silica.config" > "$app/silica.config.board"
    mv "$app/silica.config.board" "$app/silica.config"
fi
find "$work" \( -name '*.sams' -o -name '*.o' -o -name '*.iface' -o -name 'build.log' -o -name '__pycache__' -prune \) -exec rm -rf {} +

cd "$app"
start=$(date +%s)
while true; do
    set +e
    "$COMPILER" > compile.log 2>&1
    ec=$?
    set -e
    [ $ec -eq 0 ] && break
    if [ $ec -ne 75 ]; then
        echo "FAIL $test on $target: the compiler exited $ec"; tail -15 compile.log; exit 1
    fi
done
compiled=$(date +%s)

sams=()
while IFS= read -r unit; do
    [ -n "$unit" ] || continue
    sams+=("${unit%.silica}.sams")
done < silica.config
[ -f __silica_runtime.sams ] && sams+=(__silica_runtime.sams)
if ! sh "$BOARD_TOOLS/build_image.sh" -o "$app/$test" "${sams[@]}" > image.log 2>&1; then
    echo "FAIL $test on $target: the image did not build"; tail -15 image.log; exit 1
fi
if [ "${BOARD_BUILD_ONLY:-0}" = 1 ]; then
    size=$(command -v arm-none-eabi-size || echo size)
    echo "BUILT $test for $target: $($size "$app/$test.elf" 2>/dev/null | awk 'NR == 2 { print "text " $1 ", data " $2 ", bss " $3 " bytes" }')"
    exit 0
fi

python3 expected.py > want.txt
[ -s want.txt ] || { echo "FAIL $test on $target: expected.py printed nothing"; exit 1; }
exec_args=()
if [ "${BOARD_EXEC:-ram}" = flash ]; then
    case "$target" in
        STM32-L476RG_raw) exec_args=(--exec flash --yes-wear-flash) ;;
        ESP32-S3_raw) echo "board_test: running program code from flash on the ESP32-S3 is not supported by Silica's board runtime yet (docs/needed-silica-changes.md, item 21); run it from RAM" >&2; exit 2 ;;
        *) echo "board_test: BOARD_EXEC=flash is for STM32-L476RG_raw and ESP32-S3_raw" >&2; exit 2 ;;
    esac
fi
# One program on a board at a time, from this tool.
lock="$ROOT/build/board/.$(basename "$port").lock"
set +e
perl -MFcntl=:flock -e 'open(my $f, ">>", shift) or die "lock: $!\n"; flock($f, LOCK_EX) or die "lock: $!\n"; exec @ARGV or exit 127' \
    "$lock" "$PY" "$BOARD_TOOLS/run_on_board.py" --port "$port" --timeout "${BOARD_TIMEOUT:-600}" ${exec_args[@]+"${exec_args[@]}"} \
    --out run.sout "$app/$test.$EXT" 2> run.err
rc=$?
set -e
ran=$(date +%s)
if [ $rc -ne 0 ]; then
    echo "FAIL $test on $target: the runner exited $rc"; tail -15 run.err; [ -f run.sout ] && tail -5 run.sout; exit 1
fi

# run.sout is the program's output, then its exit status on a line of its own.
status=$(tail -n 1 run.sout)
# Lines that start "time:" are measurements: they are shown, and left out of the comparison.
sed '$d' run.sout > all.txt
grep '^time:' all.txt > times.txt || true
grep -v '^time:' all.txt > got.txt || true
[ -s times.txt ] && sed 's/^/  /' times.txt
timing="compile $((compiled - start)) s, run $((ran - compiled)) s"
if [ "$status" != "0" ]; then
    echo "FAIL $test on $target: the program ended with status $status ($timing)"; tail -10 got.txt; exit 1
fi
if diff -q want.txt got.txt > /dev/null; then
    echo "PASS $test on $target ($(wc -l < got.txt | tr -d ' ') lines; $timing)"
else
    echo "FAIL $test on $target ($timing)"; diff want.txt got.txt | head -20; exit 1
fi
