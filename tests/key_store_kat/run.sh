#!/bin/sh
# The runs of tests/key_store_kat (make key_store_kat; expected.py says what each must print):
#
#   sh run.sh ./key_store_kat        in tests/key_store_kat; the program's lines are added to got.txt
#
# The same program, nine times on one store. Between some runs the store's file is changed as someone who can
# write it could change it (tamper.py), and two runs have a test hook of the platform wrapper in their
# environment (PQC_KEK_TEST_KEEP: a KEK is not destroyed; PQC_KEK_TEST_SEAL_UNSEALED: the program is as one
# built with PQC_SEAL_UNSEALED_STORE=1). On Linux make starts this under one software TPM for all the runs.
set -u
program="$1"
runs=0

run() {
    runs=$((runs + 1))
    env "$@" "$program" < /dev/null >> got.txt 2> err.txt || { echo "FAIL key_store_kat: run $runs exited with status $?"; cat err.txt; exit 1; }
}

run                                         # 1: a new store
cp pqc_keys.sildat kept.sildat              #    the file as the first run left it, to put back
python3 tamper.py pqc_keys.sildat drop || exit 1
run                                         # 2: a record was taken out of the file
cp kept.sildat pqc_keys.sildat
python3 tamper.py pqc_keys.sildat count || exit 1
run                                         # 3: the count in the seal was changed
mv kept.sildat pqc_keys.sildat
run                                         # 4: the store as the first run left it
run PQC_KEK_TEST_KEEP=1                     # 5: the platform does not destroy a KEK
run                                         # 6: the store after that
python3 tamper.py pqc_keys.sildat unseal || exit 1
run                                         # 7: a store with no seal, as v0.2 wrote it
run PQC_KEK_TEST_SEAL_UNSEALED=1            # 8: the same, to a program built to seal it
run                                         # 9: the store it sealed
