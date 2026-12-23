#!/usr/bin/env bash
# Build one Silica application of this repository: compile, assemble, link.
#
#   tools/build_app.sh <app directory> [output executable]
#
# The app directory holds main.silica and a silica.config that lists the library modules it uses (as paths
# relative to the app directory, dependencies first) and then main.silica.
#
# An app that uses the hosted package (its silica.config names ../../dist/hosted/) is built in a copy under
# build/apps/<app>/, from the package for this host (docs/packaging.md): dist/hosted/ on macOS, dist/linux/ on
# Linux:
#   - the package's modules take the place of the dist/hosted/ lines, after the modules of Silica's standard
#     library that it needs (dist/hosted/stdlib.lines), which are copied from Silica;
#   - when the package's root is dangerous_PqcEncrypt (macOS: its key store reaches the Keychain through foreign
#     functions), main.silica becomes dangerous_main.silica, naming dangerous_PqcEncrypt, because a module that
#     uses a dangerous_ module must be dangerous_ itself (Silica's rule E4021);
#   - the foreign functions' C is built into dangerous_exposure_source/lib/ beside it: Silica's own store
#     wrapper (from Silica's standard library) and the platform pack's (platforms/<platform>/), and linked with
#     the archives the compiler lists in silica.link and the frameworks they need.
# PQC_PACKAGE builds it against another hosted package (tools/package.py --out) in place of dist/hosted/.
# PQC_TPM_TCTI_FROM_ENV=1 (Linux) builds a program that reads which TPM to use from the environment variable
# PQC_TPM_TCTI when it runs. Without it the program uses the machine's TPM (device:/dev/tpmrm0) and does not read
# the environment: that is the build for production. make sets it for the tests, which run against a software
# TPM; a machine with no TPM needs it too (docs/key-store.md).
# PQC_KEK_TEST_HOOKS=1 builds the platform wrapper with its test hooks (PQC_KEK_TEST_KEEP makes a destroy fail;
# PQC_KEK_TEST_SEAL_UNSEALED stands for a build with PQC_SEAL_UNSEALED_STORE=1); only make key_store_kat and
# make partner_actor_kat set it.
# PQC_SEAL_UNSEALED_STORE=1 builds a program that seals a store v0.2 wrote, which has no seal, when it reads it.
# Without it such a store is refused. It is for the one start that moves a store to v0.3: build the program
# without it again afterwards (docs/key-store.md, "A store that v0.2 wrote").
# SILICA_COMPILER overrides the compiler; the default is ../silica/binaries/silica-compiler beside this repository.
# SILICA_STDLIB overrides Silica's standard library sources; the default is the compiler's own tree
# (<compiler>/../../compiler/stdlib).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$(cd "$1" && pwd)"
NAME="$(basename "$APP")"
EXE="${2:-$APP/$NAME}"
SILICA_COMPILER="${SILICA_COMPILER:-$ROOT/../silica/binaries/silica-compiler}"
SILICA_STDLIB="${SILICA_STDLIB:-$(cd "$(dirname "$SILICA_COMPILER")/.." && pwd)/compiler/stdlib}"
case "$EXE" in /*) ;; *) EXE="$(pwd)/$EXE" ;; esac

case "$(uname -s)" in
    Darwin)
        CLANG="$(test -x /opt/homebrew/opt/llvm/bin/clang && echo /opt/homebrew/opt/llvm/bin/clang || echo clang)"
        CC=clang
        LDFLAGS=(-Wl,-e,main -Wl,-stack_size,0x10000000)
        PLATFORM=macos-applesilicon
        PLATFORM_LIBS=(-framework Security -framework CoreFoundation)
        ;;
    Linux)
        CLANG=clang
        CC=cc
        LDFLAGS=(-no-pie -rdynamic -lpthread)
        PLATFORM=linux   # one pack for Linux on AArch64 and on x86-64
        PLATFORM_LIBS=(-ltss2-esys -ltss2-tctildr)
        ;;
    *)
        echo "unsupported host: $(uname -s)" >&2
        exit 1
        ;;
esac

# The repository's own package for this host: dist/hosted/ (macOS) or dist/linux/ (make package writes both).
case "$PLATFORM" in linux) HOST_PKG="$ROOT/dist/linux" ;; *) HOST_PKG="$ROOT/dist/hosted" ;; esac
PKG="${PQC_PACKAGE:-$HOST_PKG}"
if grep -q '^\.\./\.\./dist/hosted/' "$APP/silica.config"; then
    work="$ROOT/build/apps/$NAME"
    rm -rf "$work"
    mkdir -p "$work"
    cp "$APP"/*.silica "$work/"
    main=main.silica
    if [ -f "$PKG/dangerous_PqcEncrypt.silica" ]; then
        main=dangerous_main.silica
        perl -pe 's/(?<![A-Za-z0-9_])PqcEncrypt(?![A-Za-z0-9])/dangerous_PqcEncrypt/g' "$APP/main.silica" > "$work/$main"
        rm -f "$work/main.silica"
    fi
    # silica.config: the stdlib modules and the package in place of the dist/hosted/ lines; tests/support and lib/
    # (a module the program starts itself, such as the TCP link) from here.
    while IFS= read -r unit; do
        [ -n "$unit" ] || continue
        cp "$SILICA_STDLIB/$unit" "$work/$unit"
    done < "$PKG/stdlib.lines"
    pkgdir="$PKG"
    [ "$PKG" = "$HOST_PKG" ] && pkgdir="../../../dist/$(basename "$HOST_PKG")"
    awk -v stdlib="$PKG/stdlib.lines" -v pkg="$PKG/silica.config.lines" -v main="$main" -v pkgdir="$pkgdir" '
        /^\.\.\/\.\.\/dist\/hosted\// { if (!done) { while ((getline m < stdlib) > 0) print m; while ((getline m < pkg) > 0) print pkgdir "/" m; done = 1 } next }
        /^\.\.\/support\// { sub(/^\.\.\/support\//, "../../../tests/support/"); print; next }
        /^\.\.\/\.\.\/lib\// { print "../" $0; next }
        /^main\.silica$/ { print main; next }
        { print }' "$APP/silica.config" > "$work/silica.config"
    # A test's own units of Silica's standard library (its stdlib.lines; tests/partner_actor_kat reads standard
    # input through the (:stdin) link), which its silica.config names by file name.
    if [ -f "$APP/stdlib.lines" ]; then
        while IFS= read -r unit; do
            [ -n "$unit" ] || continue
            cp "$SILICA_STDLIB/$unit" "$work/$unit"
        done < "$APP/stdlib.lines"
    fi
    # The foreign functions' C, as the archives and sidecars the compiler looks for.
    des="$work/dangerous_exposure_source"
    if [ -f "$work/dangerous_console.silica" ]; then
        mkdir -p "$des/lib" "$des/sockets"
        cp "$SILICA_STDLIB/net/silica_console_wrapper.meta" "$des/sockets/"
        "$CC" -O2 -c "$SILICA_STDLIB/net/silica_console.c" -o "$des/lib/silica_console.o"
        ar rcs "$des/lib/libsilica_console.a" "$des/lib/silica_console.o"
    fi
    # The (:tcp) carrier's sockets (the TCP link, lib/links/dangerous_pqc_tcp_link.silica).
    if [ -f "$work/dangerous_sockets.silica" ]; then
        mkdir -p "$des/lib" "$des/sockets"
        cp "$SILICA_STDLIB/net/silica_sockets_wrapper.meta" "$des/sockets/"
        "$CC" -O2 -c "$SILICA_STDLIB/net/silica_sockets.c" -o "$des/lib/silica_sockets.o"
        ar rcs "$des/lib/libsilica_sockets.a" "$des/lib/silica_sockets.o"
    fi
    if grep -q '^dangerous_store\.silica$' "$PKG/stdlib.lines"; then
        mkdir -p "$des/lib" "$des/sockets"
        cp "$SILICA_STDLIB/net/silica_store_wrapper.meta" "$des/sockets/"
        "$CC" -O2 -c "$SILICA_STDLIB/net/silica_store.c" -o "$des/lib/silica_store.o"
        ar rcs "$des/lib/libsilica_store.a" "$des/lib/silica_store.o"
    fi
    if [ -f "$PKG/dangerous_pqc_platform_key.silica" ]; then
        src="$ROOT/platforms/$PLATFORM/dangerous_exposure_source/platform_key"
        [ -d "$src" ] || { echo "FAIL: the package has dangerous_pqc_platform_key, and platforms/$PLATFORM has no wrapper for it" >&2; exit 1; }
        mkdir -p "$des/lib" "$des/platform_key"
        cp "$src"/*.meta "$des/platform_key/"
        kek_flags=()
        [ "${PQC_TPM_TCTI_FROM_ENV:-}" = 1 ] && kek_flags+=(-DPQC_TPM_TCTI_FROM_ENV)
        [ "${PQC_KEK_TEST_HOOKS:-}" = 1 ] && kek_flags+=(-DPQC_KEK_TEST_HOOKS)
        [ "${PQC_SEAL_UNSEALED_STORE:-}" = 1 ] && kek_flags+=(-DPQC_SEAL_UNSEALED_STORE)
        "$CC" -O2 -Wall ${kek_flags[@]+"${kek_flags[@]}"} -c "$src"/silica_pqc_platform_key.c -o "$des/lib/silica_pqc_platform_key.o"
        ar rcs "$des/lib/libsilica_pqc_platform_key.a" "$des/lib/silica_pqc_platform_key.o"
        if [ "$PLATFORM" = linux ]; then
            # Linux keeps the store's KEKs in a TPM 2.0. A machine without one gets no key store: the build
            # stops here. Where there is no TPM, a software one (tools/swtpm.sh) named by PQC_TPM_TCTI stands in,
            # for a program built with PQC_TPM_TCTI_FROM_ENV=1 (docs/key-store.md). build/pqc_kek, built the same
            # way, is also what tools/forget_test_store.py removes a test's KEKs with.
            "$CC" -O2 -Wall ${kek_flags[@]+"${kek_flags[@]}"} -DPQC_KEK_TOOL "$src"/silica_pqc_platform_key.c -o "$ROOT/build/pqc_kek" "${PLATFORM_LIBS[@]}"
            tpm_at=device:/dev/tpmrm0
            [ "${PQC_TPM_TCTI_FROM_ENV:-}" = 1 ] && tpm_at="${PQC_TPM_TCTI:-device:/dev/tpmrm0}"
            "$ROOT/build/pqc_kek" check || {
                echo "FAIL: this machine has no TPM 2.0 that answers at $tpm_at, and the key store on Linux keeps its keys in one." >&2
                echo "      Use a machine with a TPM 2.0 (and a user in the group tss). A program reads PQC_TPM_TCTI only when it is" >&2
                echo "      built with PQC_TPM_TCTI_FROM_ENV=1; for a machine with no TPM, run a software TPM and build that way:" >&2
                echo "      PQC_TPM_TCTI_FROM_ENV=1 PQC_TPM_TCTI=\"\$(tools/swtpm.sh start build/swtpm)\" ... (docs/key-store.md)" >&2
                exit 1
            }
        fi
    fi
    # The package's modules write their build output beside their sources (docs/needed-silica-changes.md, item
    # 16), and dist/hosted/ may hold a dangerous_exposure_source of its own for the compiler to resolve the
    # sidecars from: the same one.
    [ -d "$des" ] && { rm -rf "$PKG/dangerous_exposure_source"; cp -R "$des" "$PKG/dangerous_exposure_source"; }
    APP="$work"
fi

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
archives=()
platform_libs=()
if [ -f silica.link ]; then
    while IFS= read -r a; do archives+=("$a"); done < <(awk -F'"' '/^archive:/ { print $2 }' silica.link)
    if grep -q 'silica_pqc_platform_key' silica.link; then platform_libs=(${PLATFORM_LIBS[@]+"${PLATFORM_LIBS[@]}"}); fi
fi
"$CLANG" "${objs[@]}" ${archives[@]+"${archives[@]}"} ${platform_libs[@]+"${platform_libs[@]}"} "${LDFLAGS[@]}" -o "$EXE"
echo "built $EXE"
