# PQC_encrypt: generate the modules, package the extension, then build and run the known-answer tests.
#
#   make            same as make test
#   make generate   regenerate the generated modules from tools/gen_*.py
#   make package    write the default hosted packages (every actor): dist/hosted/ for macOS and dist/linux/ for
#                   Linux (AArch64 and x86-64); tools/package.py builds a package for one program, with only the
#                   actors it asks for (docs/packaging.md)
#   make test       build every test under tests/, run it, and compare its output with expected.py;
#                   a test also fails when its program exits with a status other than 0
#                   - hash_kat, mac_kdf_kat, aes_gcm_kat, aes_block_kat, mlkem_kat, mldsa_kat, lms_kat, pqnoise_kat: the buffer functions, called directly (the separate modules,
#                     as an application on the Nucleo uses them)
#                   - actor_kat, key_actor_kat, kem_actor_kat, signer_actor_kat, session_actor_kat: the actors, by message, built against the hosted package
#                   - key_store_kat: the key store across a restart, one program run twice on one store (macOS only)
#                   - actor_board_kat: actor_kat with a long message of 10,000 bytes, not 1,000,000, so that it fits on a board
#                     (written by tests/actor_board_kat/make.py)
#                   - acvp_aes, acvp_hash, acvp_mlkem, acvp_mldsa, acvp_lms: NIST's published test vectors (make acvp runs only these)
#                   - hosted_private_check: a direct call into the hosted package must be refused
#                   - package_check: packages built for the Nucleo compile with its cross compiler
#                   - bom_check: the CBOM agrees with the source (tools/check_cbom.py), and a release packages (tools/package.sh)
#   make clean      remove build output
#
# SILICA_COMPILER overrides the compiler (default: ../silica/binaries/silica-compiler).

SILICA_COMPILER_PATH := $(or $(SILICA_COMPILER),$(abspath ../silica/binaries/silica-compiler))

# NIST's published test vectors (tests/acvp/vectors, fetched by tools/fetch_acvp.py), run by generated programs.
ACVP_TESTS := acvp_aes acvp_hash acvp_mlkem acvp_mldsa acvp_lms

TESTS := hash_kat mac_kdf_kat aes_gcm_kat aes_block_kat mlkem_kat mldsa_kat lms_kat pqnoise_kat actor_kat actor_board_kat key_actor_kat kem_actor_kat signer_actor_kat session_actor_kat $(ACVP_TESTS)

.PHONY: test generate package clean hosted_private_check package_check bom_check key_store_kat acvp acvp_runners $(TESTS)

test: $(TESTS) key_store_kat hosted_private_check package_check bom_check

actor_kat actor_board_kat key_actor_kat kem_actor_kat signer_actor_kat session_actor_kat hosted_private_check: package

# The ACVP programs are written from the vectors before they are built; they are not kept in the repository.
$(ACVP_TESTS): acvp_runners

acvp: $(ACVP_TESTS)

acvp_runners:
	@python3 tests/acvp/gen_runners.py > /dev/null

generate:
	python3 tools/gen_sha256.py
	python3 tools/gen_sha512.py
	python3 tools/gen_keccak.py
	python3 tools/gen_aes256_gcm.py
	python3 tools/gen_pqnoise.py
	python3 tools/gen_strings.py
	python3 tools/gen_mlkem1024.py
	python3 tools/gen_mldsa87.py
	python3 tools/gen_key_store.py

package:
	@python3 tools/package.py --platform macos-applesilicon --out dist/hosted > /dev/null
	@python3 tools/package.py --platform linux-x86_64 --out dist/linux > /dev/null

package_check:
	@tools/check_packages.sh

# The bill of materials and the CBOM: the CBOM agrees with the source, and a release can be packaged.
bom_check:
	@python3 -I tools/check_cbom.py
	@tools/package.sh --out build/release-check > /dev/null

# The hosted package exports only the supervisor's entry point. This program calls a buffer function
# directly, so the compiler must refuse it, with the error for a call outside a module's exports (E1011).
hosted_private_check:
	@cd tests/$@ && rm -f build.log && while true; do "$(SILICA_COMPILER_PATH)" >> build.log 2>&1; ec=$$?; [ $$ec -eq 75 ] || break; done
	@if grep -q '^E1011$$' tests/$@/build.log; then \
		echo "PASS $@ (the direct call is refused)"; \
	else \
		echo "FAIL $@: the compiler did not refuse a direct call into the hosted package"; tail -5 tests/$@/build.log; exit 1; \
	fi

# An actor test opens the key store in its directory (pqc_keys.sildat, and on macOS its KEKs in the Keychain):
# each run begins from none and leaves none (tools/forget_test_store.py).
$(TESTS):
	@tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }
	@python3 tools/forget_test_store.py tests/$@/pqc_keys.sildat
	@cd tests/$@ && python3 expected.py > want.txt && ./$@ < /dev/null > got.txt 2> err.txt || { echo "FAIL $@: the program exited with status $$?"; cat err.txt; python3 ../../tools/forget_test_store.py pqc_keys.sildat; exit 1; }
	@python3 tools/forget_test_store.py tests/$@/pqc_keys.sildat
	@if diff -q tests/$@/want.txt tests/$@/got.txt > /dev/null; then \
		echo "PASS $@ ($$(wc -l < tests/$@/got.txt | tr -d ' ') lines)"; \
	else \
		echo "FAIL $@"; diff tests/$@/want.txt tests/$@/got.txt | head -20; exit 1; \
	fi

# The key store across a restart: the same program run twice on one store. Only where the store outlives the
# program, which needs a platform key: macOS (the Keychain). On Linux and the boards the store is in memory.
key_store_kat: package
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP $@ (a key store that outlives the program needs a platform key: macOS for now)"; exit 0; fi; \
	tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }; \
	python3 tools/forget_test_store.py tests/$@/pqc_keys.sildat; \
	cd tests/$@ && python3 expected.py > want.txt && : > got.txt && \
	for run in 1 2; do ./$@ < /dev/null >> got.txt 2> err.txt || { echo "FAIL $@: run $$run exited with status $$?"; cat err.txt; python3 ../../tools/forget_test_store.py pqc_keys.sildat; exit 1; }; done; \
	python3 ../../tools/forget_test_store.py pqc_keys.sildat; \
	if diff -q want.txt got.txt > /dev/null; then echo "PASS $@ ($$(wc -l < got.txt | tr -d ' ') lines, two runs)"; else echo "FAIL $@"; diff want.txt got.txt | head -20; exit 1; fi

clean:
	find lib tests \( -name '*.sams' -o -name '*.o' -o -name '*.iface' \) -delete
	rm -f tests/*/silica.config.compiler tests/*/silica.atoms tests/*/silica.shapes tests/*/silica.link
	rm -f tests/*/__silica_runtime.* tests/*/got.txt tests/*/want.txt tests/*/d.txt tests/*/err.txt tests/*/build.log
	for t in $(TESTS); do rm -f tests/$$t/$$t; done
	rm -f tests/acvp_*/*.silica tests/acvp_*/silica.config
	rm -rf build dist/hosted/dangerous_exposure_source dist/linux/dangerous_exposure_source
	for t in $(TESTS) key_store_kat; do python3 tools/forget_test_store.py tests/$$t/pqc_keys.sildat; done
	find dist \( -name '*.sams' -o -name '*.o' -o -name '*.iface' \) -delete
