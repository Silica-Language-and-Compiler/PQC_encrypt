/* PQC_encrypt: the platform-held key-encryption key (KEK) of the key store, Linux: a TPM 2.0.

   The KEK is 32 random bytes from the kernel's random source (getrandom), kept in the TPM's own non-volatile
   memory, in an NV index of the owner's range of the TCG registry (0x01800000 to 0x01BFFFFF; Registry of
   Reserved TPM 2.0 Handles and Localities, version 1.1, table 2). Destroying a KEK writes zeros over it and
   undefines the index, so the TPM no longer holds it: what was wrapped under it cannot be opened again. The
   destroy answers ok only when the TPM, read again afterwards, holds no index of that name.

   An index holds one KEK and the name Silica gives it ("PQC_encrypt/<store identifier>/<generation>"):
       bytes 0..3     "PQK1"
       byte  4        the length of the name, 1..91
       bytes 5..95    the name, then zeros
       bytes 96..127  the KEK
   The index for a name is found from a 64-bit FNV-1a hash of the name, and the PROBES handles after it: an
   index there that is not one of ours (another size or other attributes) or holds another name is passed
   over. Every one of the PROBES handles is looked at, so a hole left by a destroyed KEK does not hide a later
   one.

   The index is an ordinary one, read and written with the owner hierarchy's authorization, which must be
   empty (the default; a TPM whose owner has set a password answers TPM_RC_BAD_AUTH, in error_code). It is not
   subject to dictionary-attack lockout, and it is not bound to PCRs, so a software or firmware update does not
   lock the store out. What the TPM gives: the store's file alone, copied to another machine, opens nothing.
   What it does not: any process that may open the TPM device (on most systems, members of the group tss) can
   read the index. Commands go to the TPM without parameter encryption, which matters only for a discrete TPM
   whose bus an attacker can probe.

   The TPM is "device:/dev/tpmrm0", the kernel's resource manager, and the environment is not read: whoever
   starts the program cannot point it at another TPM. Only a build that defines PQC_TPM_TCTI_FROM_ENV
   (tools/build_app.sh with PQC_TPM_TCTI_FROM_ENV=1: the tests, and a machine with no TPM; docs/key-store.md)
   reads the TCTI from the environment variable PQC_TPM_TCTI (for example "swtpm:host=127.0.0.1,port=2321" for a
   software TPM) and uses the device when it is not set. Nothing falls back to anything else.

   Silica never supplies a KEK. It reads one back as four 64-bit words (silica_pqc_kek_word), so the key never
   passes through a heap string; the thread's copy is wiped when the fourth word is read, by
   silica_pqc_kek_wipe, and whenever a call fails. Every answer is the Fifi tagged result { tag, value,
   error_code }: tag 0 ok, 1 error (the TSS2 return code, or a negative errno, in error_code), 2 no such KEK. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/random.h>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_tctildr.h>

typedef struct silica_pqc_tagged {
    int64_t tag;
    int64_t value;
    int64_t error_code;
} silica_pqc_tagged;

enum { KEK_LEN = 32, NAME_MAX_LEN = 91, RECORD = 128, NAME_AT = 5, KEK_AT = 96, PROBES = 32 };
static const TPM2_HANDLE FIRST = 0x01800000, SPAN = 0x00400000;
static const TPMA_NV ATTRIBUTES = TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD | TPMA_NV_NO_DA;

static __thread uint8_t kek[KEK_LEN];
static __thread int kek_held = 0;

static void wipe_bytes(uint8_t *p, size_t n) {
    volatile uint8_t *v = p;
    for (size_t i = 0; i < n; i++) v[i] = 0;
}

static void wipe(void) {
    wipe_bytes(kek, KEK_LEN);
    kek_held = 0;
}

static silica_pqc_tagged ok(int64_t v) { silica_pqc_tagged r = {0, v, 0}; return r; }
static silica_pqc_tagged fail(int64_t tag, int64_t code) { wipe(); silica_pqc_tagged r = {tag, 0, code}; return r; }

/* A connection to the TPM, for the length of one call. */
typedef struct tpm {
    TSS2_TCTI_CONTEXT *tcti;
    ESYS_CONTEXT *esys;
} tpm;

static TSS2_RC tpm_open(tpm *t) {
    t->tcti = NULL;
    t->esys = NULL;
    /* A missing index is an answer this file expects; the TSS would log it as an error. */
    setenv("TSS2_LOG", "all+none", 0);
    const char *conf = NULL;
#ifdef PQC_TPM_TCTI_FROM_ENV
    conf = getenv("PQC_TPM_TCTI");
#endif
    TSS2_RC rc = Tss2_TctiLdr_Initialize(conf && *conf ? conf : "device:/dev/tpmrm0", &t->tcti);
    if (rc != TSS2_RC_SUCCESS) return rc;
    rc = Esys_Initialize(&t->esys, t->tcti, NULL);
    if (rc != TSS2_RC_SUCCESS) Tss2_TctiLdr_Finalize(&t->tcti);
    return rc;
}

static void tpm_close(tpm *t) {
    if (t->esys) Esys_Finalize(&t->esys);
    if (t->tcti) Tss2_TctiLdr_Finalize(&t->tcti);
}

static TPM2_HANDLE probe(const uint8_t *name, uint64_t n, int i) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (uint64_t k = 0; k < n; k++) h = (h ^ name[k]) * 0x100000001b3ULL;
    return FIRST + (TPM2_HANDLE)((h + (uint64_t)i) % SPAN);
}

/* Whether rc is the TPM's answer that no object is at a handle (TPM_RC_HANDLE, a format-one code with its
   parameter or handle number in the upper bits). */
static int no_such_handle(TSS2_RC rc) {
    return (rc & TSS2_RC_LAYER_MASK) == TSS2_TPM_RC_LAYER && (rc & TPM2_RC_FMT1) != 0 &&
           (rc & 0x3F) == (TPM2_RC_HANDLE & 0x3F);
}

/* What is at handle: 0 nothing, 1 an index of ours (with its ESYS handle in *index), 2 something of another's;
   -1 on an error, in *rc. */
static int at_handle(tpm *t, TPM2_HANDLE handle, ESYS_TR *index, TSS2_RC *rc) {
    *rc = Esys_TR_FromTPMPublic(t->esys, handle, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, index);
    if (*rc != TSS2_RC_SUCCESS) {
        if (no_such_handle(*rc)) { *rc = 0; return 0; }
        return -1;
    }
    TPM2B_NV_PUBLIC *pub = NULL;
    *rc = Esys_NV_ReadPublic(t->esys, *index, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, NULL);
    if (*rc != TSS2_RC_SUCCESS) { Esys_TR_Close(t->esys, index); return -1; }
    int mine = pub->nvPublic.dataSize == RECORD && pub->nvPublic.nameAlg == TPM2_ALG_SHA256 &&
               (pub->nvPublic.attributes & ~TPMA_NV_WRITTEN) == ATTRIBUTES;
    Esys_Free(pub);
    if (!mine) { Esys_TR_Close(t->esys, index); return 2; }
    return 1;
}

static TSS2_RC read_record(tpm *t, ESYS_TR index, uint8_t *out) {
    TPM2B_MAX_NV_BUFFER *data = NULL;
    TSS2_RC rc = Esys_NV_Read(t->esys, ESYS_TR_RH_OWNER, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                              RECORD, 0, &data);
    if (rc != TSS2_RC_SUCCESS) return rc;
    if (data->size != RECORD) { wipe_bytes(data->buffer, data->size); Esys_Free(data); return TSS2_ESYS_RC_MALFORMED_RESPONSE; }
    memcpy(out, data->buffer, RECORD);
    wipe_bytes(data->buffer, RECORD);
    Esys_Free(data);
    return TSS2_RC_SUCCESS;
}

static int names_it(const uint8_t *record, const uint8_t *name, uint64_t n) {
    return memcmp(record, "PQK1", 4) == 0 && record[4] == n && memcmp(record + NAME_AT, name, n) == 0;
}

/* Finds the index that holds `name`: 1 with its ESYS handle and, when record is given, its contents; 0 when
   none does, with the first free handle of the probes in *free_at (0 if none is free); -1 on an error. */
static int find(tpm *t, const uint8_t *name, uint64_t n, ESYS_TR *index, uint8_t *record, TPM2_HANDLE *free_at,
                TSS2_RC *rc) {
    uint8_t got[RECORD];
    if (free_at) *free_at = 0;
    for (int i = 0; i < PROBES; i++) {
        TPM2_HANDLE h = probe(name, n, i);
        ESYS_TR at;
        int r = at_handle(t, h, &at, rc);
        if (r < 0) { wipe_bytes(got, RECORD); return -1; }
        if (r == 0 && free_at && *free_at == 0) *free_at = h;
        if (r != 1) continue;
        *rc = read_record(t, at, got);
        if (*rc != TSS2_RC_SUCCESS) { Esys_TR_Close(t->esys, &at); wipe_bytes(got, RECORD); return -1; }
        if (names_it(got, name, n)) {
            if (record) memcpy(record, got, RECORD);
            wipe_bytes(got, RECORD);
            *index = at;
            return 1;
        }
        Esys_TR_Close(t->esys, &at);
    }
    wipe_bytes(got, RECORD);
    *rc = 0;
    return 0;
}

static int bad_name(const uint8_t *name_ptr, uint64_t name_len) {
    return name_ptr == 0 || name_len == 0 || name_len > NAME_MAX_LEN;
}

/* Loads the KEK named `name` into the thread's copy. tag 2 when there is none. */
silica_pqc_tagged silica_pqc_kek_load(const uint8_t *name_ptr, uint64_t name_len) {
    if (bad_name(name_ptr, name_len)) return fail(1, -EINVAL);
    tpm t;
    TSS2_RC rc = tpm_open(&t);
    if (rc != TSS2_RC_SUCCESS) return fail(1, rc);
    uint8_t record[RECORD];
    ESYS_TR index;
    int r = find(&t, name_ptr, name_len, &index, record, NULL, &rc);
    if (r == 1) Esys_TR_Close(t.esys, &index);
    tpm_close(&t);
    if (r < 0) { wipe_bytes(record, RECORD); return fail(1, rc); }
    if (r == 0) { wipe_bytes(record, RECORD); return fail(2, 0); }
    memcpy(kek, record + KEK_AT, KEK_LEN);
    wipe_bytes(record, RECORD);
    kek_held = 1;
    return ok(0);
}

/* Makes a new KEK named `name` from the kernel's random source, keeps it in the TPM and leaves it in the
   thread's copy. Fails if one of that name exists, or if none of the probed handles is free. */
silica_pqc_tagged silica_pqc_kek_create(const uint8_t *name_ptr, uint64_t name_len) {
    if (bad_name(name_ptr, name_len)) return fail(1, -EINVAL);
    tpm t;
    TSS2_RC rc = tpm_open(&t);
    if (rc != TSS2_RC_SUCCESS) return fail(1, rc);
    ESYS_TR index;
    TPM2_HANDLE free_at;
    int r = find(&t, name_ptr, name_len, &index, NULL, &free_at, &rc);
    if (r != 0) {
        if (r == 1) Esys_TR_Close(t.esys, &index);
        tpm_close(&t);
        return fail(1, r == 1 ? -EEXIST : (int64_t)rc);
    }
    if (free_at == 0) { tpm_close(&t); return fail(1, -ENOSPC); }
    if (getrandom(kek, KEK_LEN, 0) != KEK_LEN) { tpm_close(&t); return fail(1, -EIO); }

    TPM2B_AUTH no_auth = { .size = 0 };
    TPM2B_NV_PUBLIC pub = { .size = 0, .nvPublic = {
        .nvIndex = free_at, .nameAlg = TPM2_ALG_SHA256, .attributes = ATTRIBUTES,
        .authPolicy = { .size = 0 }, .dataSize = RECORD } };
    rc = Esys_NV_DefineSpace(t.esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE,
                             &no_auth, &pub, &index);
    if (rc != TSS2_RC_SUCCESS) { tpm_close(&t); return fail(1, rc); }
    TPM2B_MAX_NV_BUFFER data = { .size = RECORD };
    memset(data.buffer, 0, RECORD);
    memcpy(data.buffer, "PQK1", 4);
    data.buffer[4] = (uint8_t)name_len;
    memcpy(data.buffer + NAME_AT, name_ptr, name_len);
    memcpy(data.buffer + KEK_AT, kek, KEK_LEN);
    rc = Esys_NV_Write(t.esys, ESYS_TR_RH_OWNER, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &data, 0);
    wipe_bytes(data.buffer, RECORD);
    if (rc != TSS2_RC_SUCCESS) {
        Esys_NV_UndefineSpace(t.esys, ESYS_TR_RH_OWNER, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE);
        tpm_close(&t);
        return fail(1, rc);
    }
    Esys_TR_Close(t.esys, &index);
    tpm_close(&t);
    kek_held = 1;
    return ok(0);
}

/* Word i (0..3) of the thread's KEK, big-endian, in value. Reading word 3 wipes the copy. */
silica_pqc_tagged silica_pqc_kek_word(int64_t i) {
    if (!kek_held || i < 0 || i > 3) return fail(1, -EINVAL);
    uint64_t v = 0;
    for (int b = 0; b < 8; b++) v = (v << 8) | kek[i * 8 + b];
    silica_pqc_tagged r = ok((int64_t)v);
    if (i == 3) wipe();
    return r;
}

silica_pqc_tagged silica_pqc_kek_wipe(int64_t unused) {
    (void)unused;
    wipe();
    return ok(0);
}

/* Whether this program may seal a store that has no seal, one that v0.2 of the extension wrote: value 1 when it
   was built to (tools/build_app.sh with PQC_SEAL_UNSEALED_STORE=1), 0 otherwise. The key store asks when it
   reads a store whose commit has no seal; a program not built so refuses that store (docs/key-store.md, "A
   store that v0.2 wrote"). It is a choice of the build, not of the environment or of a file, so whoever can
   write the store cannot make it. */
silica_pqc_tagged silica_pqc_kek_seal_unsealed(int64_t unused) {
    (void)unused;
#ifdef PQC_SEAL_UNSEALED_STORE
    return ok(1);
#else
#ifdef PQC_KEK_TEST_HOOKS
    /* A test build only (make key_store_kat): PQC_KEK_TEST_SEAL_UNSEALED in the environment stands for that
       build, so one test program shows both. No other build has this code. */
    if (getenv("PQC_KEK_TEST_SEAL_UNSEALED")) return ok(1);
#endif
    return ok(0);
#endif
}

/* Writes zeros over the KEK named `name` and undefines its index: what was wrapped under it can no longer be
   opened. No such KEK is not an error. The answer is ok only when the TPM, read again after the undefine, holds
   no index of that name: the key store answers a forget from this (docs/key-store.md). The index is undefined
   even when the zeros could not be written, since it is the undefine that takes the KEK out of the TPM. An index
   that is still there is error_code -EEXIST. */
silica_pqc_tagged silica_pqc_kek_destroy(const uint8_t *name_ptr, uint64_t name_len) {
    if (bad_name(name_ptr, name_len)) return fail(1, -EINVAL);
    tpm t;
    TSS2_RC rc = tpm_open(&t);
    if (rc != TSS2_RC_SUCCESS) return fail(1, rc);
    ESYS_TR index;
    int64_t code = 0;
    int r = find(&t, name_ptr, name_len, &index, NULL, NULL, &rc);
    if (r < 0) code = rc;
#ifdef PQC_KEK_TEST_HOOKS
    /* A test build only (tools/build_app.sh with PQC_KEK_TEST_HOOKS=1; make key_store_kat): with
       PQC_KEK_TEST_KEEP set in the environment, a KEK that exists is not destroyed and the call fails, which
       is how the test shows what the store does then. No other build has this code. */
    if (r == 1 && getenv("PQC_KEK_TEST_KEEP")) {
        Esys_TR_Close(t.esys, &index);
        tpm_close(&t);
        return fail(1, -EPERM);
    }
#endif
    if (r == 1) {
        TPM2B_MAX_NV_BUFFER zeros = { .size = RECORD };
        memset(zeros.buffer, 0, RECORD);
        (void)Esys_NV_Write(t.esys, ESYS_TR_RH_OWNER, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &zeros, 0);
        rc = Esys_NV_UndefineSpace(t.esys, ESYS_TR_RH_OWNER, index, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE);
        if (rc != TSS2_RC_SUCCESS) {
            Esys_TR_Close(t.esys, &index);
            r = -1;
            code = rc;
        } else {
            /* Read the TPM again: the name must be gone. */
            r = find(&t, name_ptr, name_len, &index, NULL, NULL, &rc);
            if (r < 0) code = rc;
            if (r == 1) {
                Esys_TR_Close(t.esys, &index);
                r = -1;
                code = -EEXIST;
            }
        }
    }
    tpm_close(&t);
    if (r < 0) return fail(1, code);
    return ok(0);
}

#ifdef PQC_KEK_TOOL
/* tools: `pqc_kek destroy NAME...` destroys KEKs by name (tools/forget_test_store.py, for a store a test left
   in a real TPM); `pqc_kek check` exits 0 when the TPM answers (tools/build_app.sh). The tool reaches the TPM
   as the program built with it does: the device, or what PQC_TPM_TCTI names when it was built with
   PQC_TPM_TCTI_FROM_ENV. */
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "check") == 0) {
        tpm t;
        TSS2_RC rc = tpm_open(&t);
        if (rc == TSS2_RC_SUCCESS) {
            TPM2B_DIGEST *random = NULL;
            rc = Esys_GetRandom(t.esys, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, 8, &random);
            if (rc == TSS2_RC_SUCCESS) Esys_Free(random);
            tpm_close(&t);
        }
        if (rc != TSS2_RC_SUCCESS) { fprintf(stderr, "no TPM 2.0 answers (TSS2 0x%x)\n", (unsigned)rc); return 1; }
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "destroy") == 0) {
        int status = 0;
        for (int i = 2; i < argc; i++) {
            silica_pqc_tagged r = silica_pqc_kek_destroy((const uint8_t *)argv[i], strlen(argv[i]));
            if (r.tag != 0) { fprintf(stderr, "%s: 0x%llx\n", argv[i], (unsigned long long)r.error_code); status = 1; }
        }
        return status;
    }
    fprintf(stderr, "usage: pqc_kek check | pqc_kek destroy NAME...\n");
    return 2;
}
#endif
