#!/usr/bin/env bash
# Build one Silica application of this repository: compile, assemble, link.
#
#   tools/build_app.sh <app directory> [output executable]
#
# The app directory holds main.silica and a silica.config that lists the library modules it uses (as paths
# relative to the app directory, dependencies first) and then main.silica.
# SILICA_COMPILER overrides the compiler; the default is ../silica/binaries/silica-compiler beside this repository.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$(cd "$1" && pwd)"
EXE="${2:-$APP/$(basename "$APP")}"
SILICA_COMPILER="${SILICA_COMPILER:-$ROOT/../silica/binaries/silica-compiler}"

case "$(uname -s)" in
    Darwin)
        CLANG="$(test -x /opt/homebrew/opt/llvm/bin/clang && echo /opt/homebrew/opt/llvm/bin/clang || echo clang)"
        LDFLAGS=(-Wl,-e,main -Wl,-stack_size,0x10000000)
        ;;
    Linux)
        CLANG=clang
        LDFLAGS=(-no-pie -rdynamic -lpthread)
        ;;
    *)
        echo "unsupported host: $(uname -s)" >&2
        exit 1
        ;;
esac

cd "$APP"
# The compiler compiles one unit per process and exits 75 to be started again for the next one.
while true; do
    set +e
    "$SILICA_COMPILER"
    ec=$?
    set -e
    if [ $ec -eq 0 ]; then break; fi
    if [ $ec -ne 75 ]; then echo "FAIL: compiler exited $ec" >&2; exit $ec; fi
done

objs=()
while IFS= read -r unit; do
    [ -n "$unit" ] || continue
    sams="${unit%.silica}.sams"
    obj="${unit%.silica}.o"
    "$CLANG" -x assembler -c "$sams" -o "$obj"
    objs+=("$obj")
done < silica.config
if [ -f __silica_runtime.sams ]; then
    "$CLANG" -x assembler -c __silica_runtime.sams -o __silica_runtime.o
    objs+=(__silica_runtime.o)
fi
"$CLANG" "${objs[@]}" "${LDFLAGS[@]}" -o "$EXE"
echo "built $EXE"
