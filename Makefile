# PQC_encrypt: generate the modules, then build and run the known-answer tests.
#
#   make            same as make test
#   make generate   regenerate the generated modules from tools/gen_*.py
#   make test       build every test under tests/, run it, and compare its output with expected.py;
#                   a test also fails when its program exits with a status other than 0
#   make clean      remove build output
#
# SILICA_COMPILER overrides the compiler (default: ../silica/binaries/silica-compiler).

TESTS := hash_kat mac_kdf_kat

.PHONY: test generate clean $(TESTS)

test: $(TESTS)

generate:
	python3 tools/gen_sha256.py
	python3 tools/gen_sha512.py
	python3 tools/gen_keccak.py

$(TESTS):
	@tools/build_app.sh tests/$@ > tests/$@/build.log 2>&1 || { cat tests/$@/build.log; exit 1; }
	@cd tests/$@ && python3 expected.py > want.txt && ./$@ < /dev/null > got.txt 2> err.txt || { echo "FAIL $@: the program exited with status $$?"; cat err.txt; exit 1; }
	@if diff -q tests/$@/want.txt tests/$@/got.txt > /dev/null; then \
		echo "PASS $@ ($$(wc -l < tests/$@/got.txt | tr -d ' ') lines)"; \
	else \
		echo "FAIL $@"; diff tests/$@/want.txt tests/$@/got.txt | head -20; exit 1; \
	fi

clean:
	find lib tests \( -name '*.sams' -o -name '*.o' -o -name '*.iface' \) -delete
	rm -f tests/*/silica.config.compiler tests/*/silica.atoms tests/*/silica.shapes tests/*/silica.link
	rm -f tests/*/__silica_runtime.* tests/*/got.txt tests/*/want.txt tests/*/d.txt tests/*/err.txt tests/*/build.log
	for t in $(TESTS); do rm -f tests/$$t/$$t; done
