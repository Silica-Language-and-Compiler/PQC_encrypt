/* PQC_encrypt: the platform-held key-encryption key (KEK) of the key store, macOS.

   The KEK is 32 random bytes made by the system's random source and kept in the login Keychain as a
   generic-password item (service "PQC_encrypt key store", account = the name Silica gives). Silica never
   supplies a KEK. It reads one back as four 64-bit words (silica_pqc_kek_word), so the key never passes
   through a heap string; the thread's copy is wiped when the fourth word is read, by silica_pqc_kek_wipe,
   and whenever a call fails.

   Which keychain, and what the item's attributes do (measured 2026-12-22, macOS 27.2; docs/key-store.md,
   "macOS"). An item is asked for as never synchronised (kSecAttrSynchronizable false) and as usable on this
   device only, while it is unlocked (kSecAttrAccessibleWhenUnlockedThisDeviceOnly). The login keychain is a
   file keychain, which takes both attributes and records neither: it synchronises no item, and it is itself
   a file (~/Library/Keychains/login.keychain-db) that a backup copies and restores, with every KEK that was
   in it. Only the data-protection keychain (kSecUseDataProtectionKeychain) keeps an item on the device and
   out of backups, and it refuses a program that is not signed with a keychain-access-group or application
   identifier entitlement (errSecMissingEntitlement, -34018), as a program built by tools/build_app.sh is
   not. So the item stays in the login keychain, and a destroyed KEK is gone from this keychain but not from
   a backup of it.

   Every answer is the Fifi tagged result { tag, value, error_code }: tag 0 ok, 1 error (the
   Security framework's OSStatus in error_code), 2 no such item. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

typedef struct silica_pqc_tagged {
    int64_t tag;
    int64_t value;
    int64_t error_code;
} silica_pqc_tagged;

static __thread uint8_t kek[32];
static __thread int kek_held = 0;

static const char *SERVICE = "PQC_encrypt key store";

static void wipe(void) {
    volatile uint8_t *p = kek;
    for (int i = 0; i < 32; i++) p[i] = 0;
    kek_held = 0;
}

static silica_pqc_tagged ok(int64_t v) { silica_pqc_tagged r = {0, v, 0}; return r; }
static silica_pqc_tagged fail(int64_t tag, int64_t code) { wipe(); silica_pqc_tagged r = {tag, 0, code}; return r; }

static CFMutableDictionaryRef query_for(const uint8_t *name, uint64_t n) {
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef service = CFStringCreateWithCString(NULL, SERVICE, kCFStringEncodingUTF8);
    CFStringRef account = CFStringCreateWithBytes(NULL, name, (CFIndex)n, kCFStringEncodingUTF8, false);
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrService, service);
    if (account) CFDictionarySetValue(q, kSecAttrAccount, account);
    CFRelease(service);
    if (account) CFRelease(account);
    return q;
}

/* Loads the KEK named `name` into the thread's copy. tag 2 when there is none. */
silica_pqc_tagged silica_pqc_kek_load(const uint8_t *name_ptr, uint64_t name_len) {
    if (name_ptr == 0 || name_len == 0 || name_len > 200) return fail(1, -50);
    CFMutableDictionaryRef q = query_for(name_ptr, name_len);
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
    CFTypeRef out = NULL;
    OSStatus s = SecItemCopyMatching(q, &out);
    CFRelease(q);
    if (s == errSecItemNotFound) return fail(2, s);
    if (s != errSecSuccess || out == NULL) return fail(1, s);
    CFDataRef data = (CFDataRef)out;
    if (CFDataGetLength(data) != 32) { CFRelease(out); return fail(1, -26276); }
    CFDataGetBytes(data, CFRangeMake(0, 32), kek);
    /* The CFData's own bytes are not ours to wipe; it is released at once. */
    CFRelease(out);
    kek_held = 1;
    return ok(0);
}

/* Makes a new KEK named `name` from the system's random source, keeps it in the Keychain and leaves
   it in the thread's copy. Fails if one of that name exists. */
silica_pqc_tagged silica_pqc_kek_create(const uint8_t *name_ptr, uint64_t name_len) {
    if (name_ptr == 0 || name_len == 0 || name_len > 200) return fail(1, -50);
    if (SecRandomCopyBytes(kSecRandomDefault, 32, kek) != errSecSuccess) return fail(1, -1);
    CFMutableDictionaryRef q = query_for(name_ptr, name_len);
    CFDataRef data = CFDataCreate(NULL, kek, 32);
    CFDictionarySetValue(q, kSecValueData, data);
    /* Never synchronised, and for this device only. The login keychain records neither (the header). */
    CFDictionarySetValue(q, kSecAttrSynchronizable, kCFBooleanFalse);
    CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly);
    OSStatus s = SecItemAdd(q, NULL);
    CFRelease(data);
    CFRelease(q);
    if (s != errSecSuccess) return fail(1, s);
    kek_held = 1;
    return ok(0);
}

/* Word i (0..3) of the thread's KEK, big-endian, in value. Reading word 3 wipes the copy. */
silica_pqc_tagged silica_pqc_kek_word(int64_t i) {
    if (!kek_held || i < 0 || i > 3) return fail(1, -50);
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

/* Whether the Keychain holds an item named `name`: errSecSuccess when it does, errSecItemNotFound when it does
   not, another status when it cannot be told. Only the item's presence is asked for, never its data. */
static OSStatus present(const uint8_t *name_ptr, uint64_t name_len) {
    CFMutableDictionaryRef q = query_for(name_ptr, name_len);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
    OSStatus s = SecItemCopyMatching(q, NULL);
    CFRelease(q);
    return s;
}

/* Removes the KEK named `name` from the Keychain: what was wrapped under it can no longer be opened.
   No such item is not an error. The answer is ok only when the Keychain, asked again after the delete, says
   that no item of that name is left: the key store answers a forget from this (docs/key-store.md). An item
   that is still there is error_code -2. */
silica_pqc_tagged silica_pqc_kek_destroy(const uint8_t *name_ptr, uint64_t name_len) {
    if (name_ptr == 0 || name_len == 0 || name_len > 200) return fail(1, -50);
#ifdef PQC_KEK_TEST_HOOKS
    /* A test build only (tools/build_app.sh with PQC_KEK_TEST_HOOKS=1; make key_store_kat): with
       PQC_KEK_TEST_KEEP set in the environment, a KEK that exists is not destroyed and the call fails, which
       is how the test shows what the store does then. No other build has this code. */
    if (getenv("PQC_KEK_TEST_KEEP") && present(name_ptr, name_len) != errSecItemNotFound) return fail(1, -3);
#endif
    CFMutableDictionaryRef q = query_for(name_ptr, name_len);
    OSStatus s = SecItemDelete(q);
    CFRelease(q);
    if (s != errSecSuccess && s != errSecItemNotFound) return fail(1, s);
    s = present(name_ptr, name_len);
    if (s == errSecSuccess) return fail(1, -2);
    if (s != errSecItemNotFound) return fail(1, s);
    return ok(0);
}
