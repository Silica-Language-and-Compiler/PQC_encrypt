#!/usr/bin/env bash
# Check that packages built for the Nucleo compile with the Nucleo cross compiler.
#
#   tools/check_packages.sh
#
# It builds two packages with tools/package.py and compiles each one (to assembly; nothing is linked or run):
#   - functions only: pqc_aes256_gcm, the whole of what a board program needs to encrypt and decrypt;
#   - every actor, with the supervisor, plus function modules called directly.
# SILICA_BOARD_COMPILER overrides the compiler (default: ../silica/binaries/silica-compiler-STM32-L476RG_raw).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COMPILER="${SILICA_BOARD_COMPILER:-$ROOT/../silica/binaries/silica-compiler-STM32-L476RG_raw}"
WORK="$ROOT/build/package_check"

compile_package() {
    local dir="$1"
    cd "$dir"
    while true; do
        set +e
        "$COMPILER" > build.log 2>&1
        ec=$?
        set -e
        if [ $ec -eq 0 ]; then return 0; fi
        if [ $ec -ne 75 ]; then tail -12 build.log; return 1; fi
    done
}

rm -rf "$WORK"
mkdir -p "$WORK"

python3 "$ROOT/tools/package.py" --target nucleo --actors none --functions pqc_aes256_gcm --out "$WORK/cipher_only" > /dev/null
cp "$WORK/cipher_only/silica.config.lines" "$WORK/cipher_only/silica.config"
compile_package "$WORK/cipher_only" || { echo "FAIL package_check: the functions-only package does not compile for the Nucleo"; exit 1; }

python3 "$ROOT/tools/package.py" --target nucleo --actors all --functions pqc_hkdf,pqc_aes256_gcm --out "$WORK/everything" > /dev/null
cp "$ROOT/tests/support/Supervisor.silica" "$WORK/everything/"
# The key store's (:memory) carrier and its log, from Silica's standard library.
STDLIB="${SILICA_STDLIB:-$ROOT/../silica/compiler/stdlib}"
while IFS= read -r unit; do [ -n "$unit" ] && cp "$STDLIB/$unit" "$WORK/everything/"; done < "$WORK/everything/stdlib.lines"
{ echo "Supervisor.silica"; cat "$WORK/everything/stdlib.lines" "$WORK/everything/silica.config.lines"; } > "$WORK/everything/silica.config"
compile_package "$WORK/everything" || { echo "FAIL package_check: the package with every actor does not compile for the Nucleo"; exit 1; }

echo "PASS package_check (2 Nucleo packages compile: $(wc -l < "$WORK/cipher_only/silica.config" | tr -d ' ') and $(wc -l < "$WORK/everything/silica.config" | tr -d ' ') modules)"
