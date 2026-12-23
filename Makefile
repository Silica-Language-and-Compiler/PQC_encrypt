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
#                   - key_store_kat: the key store across restarts, one program run nine times on one store: with the
#                     file changed (refused), with a platform that does not destroy a KEK, and on a store with no seal
#                   - partner_actor_kat: the partner protocol, a device, a controller and a device whose stores fail, against a driver in Python
#                     that plays the other side with the references of the other tests
#                   - tcp_link_kat: the TCP link, a controller and two devices as three programs over 127.0.0.1
#                   - actor_board_kat: actor_kat with a long message of 10,000 bytes, not 1,000,000, so that it fits on a board
#                     (written by tests/actor_board_kat/make.py)
#                   - session_board_kat: session_actor_kat as a board can hold it: no message of 65,535 bytes, and unfinished
#                     handshakes forgotten when they are no longer used (written by tests/session_board_kat/make.py)
#                   - acvp_aes, acvp_hash, acvp_mlkem, acvp_mldsa, acvp_lms: NIST's published test vectors (make acvp runs only these)
#                   - hosted_private_check: a direct call into the hosted package must be refused
#                   - bom_check: the CBOM agrees with the source (tools/check_cbom.py), and a release packages (tools/package.sh)
#   make package_check  packages built for the Nucleo compile with its cross compiler. Not part of make test: the
#                   Nucleo is not currently supported (README, "Supported platforms"); kept for when board work resumes
#   make clean      remove build output
#
# SILICA_COMPILER overrides the compiler (default: ../silica/binaries/silica-compiler).

SILICA_COMPILER_PATH := $(or $(SILICA_COMPILER),$(abspath ../silica/binaries/silica-compiler))
# Silica's standard library sources, beside the compiler (as tools/build_app.sh finds them).
SILICA_STDLIB_PATH := $(or $(SILICA_STDLIB),$(abspath $(dir $(SILICA_COMPILER_PATH))../compiler/stdlib))

# On Linux the key store keeps its KEKs in a TPM 2.0 (docs/key-store.md). A test is built and run against a fresh
# software TPM (tools/swtpm.sh), which it leaves behind, unless PQC_TPM_TCTI names a TPM to use instead
# (PQC_TPM_TCTI=device:/dev/tpmrm0 make key_store_kat runs it against the machine's own).
TPM := $(if $(and $(filter Linux,$(shell uname -s)),$(if $(PQC_TPM_TCTI),,yes)),$(CURDIR)/tools/swtpm.sh run,)
# A program reads PQC_TPM_TCTI only when it is built to (tools/build_app.sh): the tests are, and a build without
# this, as a program for production is built, uses the machine's TPM whatever its environment says.
export PQC_TPM_TCTI_FROM_ENV := 1

# NIST's published test vectors (tests/acvp/vectors, fetched by tools/fetch_acvp.py), run by generated programs.
ACVP_TESTS := acvp_aes acvp_hash acvp_mlkem acvp_mldsa acvp_lms

TESTS := hash_kat mac_kdf_kat aes_gcm_kat aes_block_kat mlkem_kat mldsa_kat lms_kat pqnoise_kat actor_kat actor_board_kat key_actor_kat kem_actor_kat signer_actor_kat session_actor_kat session_board_kat $(ACVP_TESTS)

.PHONY: test generate package clean hosted_private_check package_check bom_check key_store_kat partner_actor_kat tcp_link_kat acvp acvp_runners $(TESTS)

test: $(TESTS) key_store_kat partner_actor_kat tcp_link_kat hosted_private_check bom_check

actor_kat actor_board_kat key_actor_kat kem_actor_kat signer_actor_kat session_actor_kat session_board_kat hosted_private_check: package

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
# directly, so the compiler must refuse it, with the error for a call outside a module's exports (E1011). The
# package uses the ETF wire modules of Silica's standard library, which are copied in beside it.
hosted_private_check:
	@cp "$(SILICA_STDLIB_PATH)/WireFormat.silica" "$(SILICA_STDLIB_PATH)/wire_etf.silica" tests/$@/
	@cd tests/$@ && rm -f build.log && while true; do "$(SILICA_COMPILER_PATH)" >> build.log 2>&1; ec=$$?; [ $$ec -eq 75 ] || break; done
	@if grep -q '^E1011$$' tests/$@/build.log; then \
		echo "PASS $@ (the direct call is refused)"; \
	else \
		echo "FAIL $@: the compiler did not refuse a direct call into the hosted package"; tail -5 tests/$@/build.log; exit 1; \
	fi

# An actor test opens the stores in its directory (pqc_keys.sildat and pqc_partner.sildat, and on macOS their KEKs in
# the Keychain):
# each run begins from none and leaves none (tools/forget_test_store.py).
$(TESTS):
	@$(TPM) tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }
	@python3 tools/forget_test_store.py tests/$@/pqc_keys.sildat tests/$@/pqc_partner.sildat
	@cd tests/$@ && python3 expected.py > want.txt && $(TPM) ./$@ < /dev/null > got.txt 2> err.txt || { echo "FAIL $@: the program exited with status $$?"; cat err.txt; python3 ../../tools/forget_test_store.py pqc_keys.sildat pqc_partner.sildat; exit 1; }
	@python3 tools/forget_test_store.py tests/$@/pqc_keys.sildat tests/$@/pqc_partner.sildat
	@if diff -q tests/$@/want.txt tests/$@/got.txt > /dev/null; then \
		echo "PASS $@ ($$(wc -l < tests/$@/got.txt | tr -d ' ') lines)"; \
	else \
		echo "FAIL $@"; diff tests/$@/want.txt tests/$@/got.txt | head -20; exit 1; \
	fi

# The key store across restarts: the same program run nine times on one store (tests/key_store_kat/run.sh), with
# its KEKs in the Keychain (macOS) or a TPM 2.0 (Linux: one software TPM for all the runs, unless PQC_TPM_TCTI
# names one). Before the second and third runs the file is changed (a record taken out, the seal's count changed:
# tests/key_store_kat/tamper.py), and the store must be refused. In the fifth run the platform does not destroy a
# KEK (PQC_KEK_TEST_KEEP, which only a wrapper built with PQC_KEK_TEST_HOOKS=1 reads, as this test's is): a forget
# must then not be answered :pqc_done, and the sixth run finds the store in use again. The last three are on the
# file as v0.2 would have written it, with no seal: refused, then sealed by a program built to
# (PQC_KEK_TEST_SEAL_UNSEALED stands for that build), then read as any store (tests/key_store_kat/expected.py).
# The boards' store is in memory, so this is a host test.
key_store_kat: package
	@PQC_KEK_TEST_HOOKS=1 $(TPM) tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }; \
	python3 tools/forget_test_store.py tests/$@/pqc_keys.sildat tests/$@/pqc_partner.sildat; \
	cd tests/$@ && python3 expected.py > want.txt && : > got.txt && \
	$(TPM) sh run.sh ./$@ || { python3 ../../tools/forget_test_store.py pqc_keys.sildat pqc_partner.sildat; exit 1; }; \
	python3 ../../tools/forget_test_store.py pqc_keys.sildat pqc_partner.sildat; \
	if diff -q want.txt got.txt > /dev/null; then echo "PASS $@ ($$(wc -l < got.txt | tr -d ' ') lines, nine runs)"; else echo "FAIL $@"; diff want.txt got.txt | head -20; exit 1; fi

# The partner protocol: driver.py runs the program in three scenarios (a device, a controller, and a device whose
# stores fail), each with restarts, and plays everything outside it with the Python references
# (tests/partner_actor_kat/driver.py). The wrapper is built with its test hook (PQC_KEK_TEST_HOOKS, as key_store_kat's
# is), which the third scenario and the last run of the second use: there the platform does not destroy a KEK (PQC_KEK_TEST_KEEP). On Linux the program and
# the driver's removal of the stores share one software TPM, as key_store_kat does.
partner_actor_kat: package
	@PQC_KEK_TEST_HOOKS=1 $(TPM) tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }; \
	cd tests/$@ && python3 driver.py --expected > want.txt && \
	{ $(TPM) python3 driver.py ./$@ > got.txt 2> err.txt || { echo "FAIL $@: the driver stopped"; tail -3 got.txt; cat err.txt; exit 1; }; } && \
	if diff -q want.txt got.txt > /dev/null; then echo "PASS $@ ($$(wc -l < got.txt | tr -d ' ') checks, three scenarios, each with restarts)"; else echo "FAIL $@"; diff want.txt got.txt | head -20; exit 1; fi

# The TCP link: driver.py runs the program three times at once (a controller and two devices), which speak only over
# TCP on 127.0.0.1 (tests/tcp_link_kat/driver.py). On Linux the three share one software TPM.
tcp_link_kat: package
	@$(TPM) tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }; \
	cd tests/$@ && python3 driver.py --expected > want.txt && \
	{ $(TPM) python3 driver.py ./$@ > got.txt 2> err.txt || { echo "FAIL $@: the driver stopped"; tail -3 got.txt; cat err.txt; exit 1; }; } && \
	if diff -q want.txt got.txt > /dev/null; then echo "PASS $@ ($$(wc -l < got.txt | tr -d ' ') checks, three programs over TCP)"; else echo "FAIL $@"; diff want.txt got.txt | head -20; exit 1; fi

clean:
	find lib tests \( -name '*.sams' -o -name '*.o' -o -name '*.iface' \) -delete
	rm -f tests/partner_actor_kat/partner_actor_kat tests/tcp_link_kat/tcp_link_kat tests/key_store_kat/kept.sildat
	rm -f tests/*/silica.config.compiler tests/*/silica.atoms tests/*/silica.shapes tests/*/silica.link
	rm -f tests/*/__silica_runtime.* tests/*/got.txt tests/*/want.txt tests/*/d.txt tests/*/err.txt tests/*/build.log
	for t in $(TESTS); do rm -f tests/$$t/$$t; done
	rm -f tests/acvp_*/*.silica tests/acvp_*/silica.config
	rm -rf build dist/hosted/dangerous_exposure_source dist/linux/dangerous_exposure_source
	for t in $(TESTS) key_store_kat; do python3 tools/forget_test_store.py tests/$$t/pqc_keys.sildat tests/$$t/pqc_partner.sildat; done
	find dist \( -name '*.sams' -o -name '*.o' -o -name '*.iface' \) -delete
