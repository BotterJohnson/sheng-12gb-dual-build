// Offline regression for the sheng dual-system RootLayout.h. All I/O is synthetic.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#undef far
#define bzero(ptr, bytes) std::memset((ptr), 0, (bytes))

// The production parser expects the three OpenSSL SHA-256 calls.
struct SHA256_CTX {
    BCRYPT_ALG_HANDLE provider = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
};
static void checkStatus(NTSTATUS status) {
    if (status < 0) {
        std::fprintf(stderr, "Windows SHA-256 error 0x%lx\n", static_cast<unsigned long>(status));
        std::exit(2);
    }
}
static void SHA256_Init(SHA256_CTX *ctx) {
    checkStatus(BCryptOpenAlgorithmProvider(&ctx->provider, BCRYPT_SHA256_ALGORITHM, nullptr, 0));
    checkStatus(BCryptCreateHash(ctx->provider, &ctx->hash, nullptr, 0, nullptr, 0, 0));
}
static void SHA256_Update(SHA256_CTX *ctx, const uint8_t *data, size_t length) {
    checkStatus(BCryptHashData(ctx->hash, const_cast<uint8_t *>(data), ULONG(length), 0));
}
static void SHA256_Final(uint8_t *result, SHA256_CTX *ctx) {
    checkStatus(BCryptFinishHash(ctx->hash, result, 32, 0));
    checkStatus(BCryptDestroyHash(ctx->hash));
    checkStatus(BCryptCloseAlgorithmProvider(ctx->provider, 0));
}
#elif defined(__APPLE__)
#define COMMON_DIGEST_FOR_OPENSSL
#include <CommonCrypto/CommonDigest.h>
#include <strings.h>
#else
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/sha.h>
#include <strings.h>
#endif

#include "RootDiagnostics.h"
constexpr unsigned kDataMax = 131072;
constexpr int kIOReturnSuccess = 0;
static UfsRootDiagnostics gRootDiagnostic;

constexpr uint64_t firstAndroid = 3094592;
constexpr uint64_t lastMac = 64006911;
constexpr uint64_t firstMac = lastMac + 1 - (100ULL << 30) / 4096;
constexpr unsigned androidSlot = 29;
constexpr unsigned macSlot = 30;
static uint8_t header[4096], entries[128 * 128], manifest[4096];
static size_t manifestReads, unexpectedReads;

// Fail even on a speculative read of the Android data. Only three reads are legal.
static int hostRead4k(uint8_t lun, uint64_t lba, uint32_t blocks, void *dest) {
    if (lun == 0 && lba == 1 && blocks == 1) {
        std::memcpy(dest, header, sizeof header);
    } else if (lun == 0 && lba == 2 && blocks == 4) {
        std::memcpy(dest, entries, sizeof entries);
    } else if (lun == 0 && lba == firstMac && blocks == 1) {
        ++manifestReads;
        std::memcpy(dest, manifest, sizeof manifest);
    } else {
        ++unexpectedReads;
        std::fprintf(stderr, "Unexpected read LUN %u LBA %llu blocks %u\n",
                     lun, static_cast<unsigned long long>(lba), blocks);
        return 1;
    }
    return kIOReturnSuccess;
}
#include "RootLayout.h"

static void put32(uint8_t *dest, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) dest[i] = uint8_t(value >> (i * 8));
}
static void put64(uint8_t *dest, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) dest[i] = uint8_t(value >> (i * 8));
}
static uint8_t *entry(unsigned slot) { return entries + (slot - 1) * 128; }
static void partition(unsigned slot, const char *name, uint64_t first, uint64_t last) {
    uint8_t *p = entry(slot);
    std::memset(p, 0, 128);
    p[0] = 1;
    p[16] = uint8_t(slot);
    put64(p + 32, first);
    put64(p + 40, last);
    for (unsigned i = 0; name[i]; ++i) p[56 + i * 2] = uint8_t(name[i]);
}
static void fixture() {
    std::memset(header, 0, sizeof header);
    std::memset(entries, 0, sizeof entries);
    std::memset(manifest, 0, sizeof manifest);
    manifestReads = 0;
    unexpectedReads = 0;
    std::memcpy(header, "EFI PART", 8);
    put32(header + 8, 0x10000);
    put32(header + 12, 92);
    put64(header + 24, 1);
    put64(header + 32, 64007167);
    put64(header + 40, 6);
    put64(header + 48, 64007162);
    put64(header + 72, 2);
    put32(header + 80, 128);
    put32(header + 84, 128);
    partition(androidSlot, "userdata", firstAndroid, firstMac - 1);
    partition(macSlot, "unixnu", firstMac, lastMac);
    std::memcpy(manifest, "SHNGROOT", 8);
    put32(manifest + 8, 2);
    put32(manifest + 12, 4);
    put64(manifest + 16, 16ULL << 30);
    const char *names[] = {"OS", "SystemOS", "OS.vroot", "SystemOS.vroot"};
    for (unsigned i = 0; i < 4; ++i) {
        uint8_t *p = manifest + 24 + i * 128;
        std::strcpy(reinterpret_cast<char *>(p), names[i]);
        put64(p + 32, (i + 1) * 1048576);
        put64(p + 40, 1048576);
        put32(p + 48, i < 2 ? 512 : 4096);
        put32(p + 52, i < 2 ? 1 : 3);
    }
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, manifest, 4064);
    SHA256_Final(manifest + 4064, &ctx);
}
static void checksums() {
    put32(header + 88, rootCrc32(entries, sizeof entries));
    put32(header + 16, rootCrc32(header, 92, true));
}
static unsigned tests = 0, failures = 0;
static void run(const char *name, void (*mutate)(), bool valid = false,
                bool rehash = true, bool corruptManifest = false) {
    fixture();
    checksums();
    mutate();
    if (rehash) checksums();
    RootLayout layout{};
    const char *reason = nullptr;
    const bool found = findRootLayout(&layout, &reason);
    // NativeUfs.cpp checks manifestStatus before it enables any write windows.
    const bool accepted = found && layout.manifestStatus == 0;
    const bool matches = layout.userdataFirst == firstMac && layout.userdataLast == lastMac
                      && layout.windows == 2 && layout.objects == 2;
    const bool passed = accepted == valid && (!accepted || matches) && unexpectedReads == 0
                     && manifestReads == size_t(valid || corruptManifest);
    ++tests;
    if (!passed) ++failures;
    std::printf("%s %s (accepted=%d, manifest reads=%zu, illegal reads=%zu, reason=%s)\n",
                passed ? "PASS" : "FAIL", name, accepted, manifestReads, unexpectedReads,
                reason ? reason : (layout.manifestStatus ? "bad manifest" : "none"));
}

int main() {
    run("100 GiB unixnu adjacent to userdata", [] {}, true);
    run("GPT entry order reversed", [] {
        std::swap_ranges(entry(androidSlot), entry(androidSlot) + 128, entry(macSlot));
    }, true);
    run("unmodified ColorOS GPT", [] {
        std::memset(entry(macSlot), 0, 128);
        put64(entry(androidSlot) + 40, 64007162);
    });
    run("missing userdata", [] { std::memset(entry(androidSlot), 0, 128); });
    run("wrong name", [] { partition(macSlot, "macos", firstMac, lastMac); });
    run("wrong Android name", [] {
        partition(androidSlot, "userdata_old", firstAndroid, firstMac - 1);
    });
    run("reversed partition locations", [] {
        constexpr uint64_t end = firstAndroid + (100ULL << 30) / 4096;
        partition(androidSlot, "unixnu", firstAndroid, end - 1);
        partition(macSlot, "userdata", end, lastMac);
    });
    run("prefix collision", [] { partition(macSlot, "unixnu_old", firstMac, lastMac); });
    run("wrong case", [] { partition(macSlot, "UnixNU", firstMac, lastMac); });
    run("UTF-16 high byte", [] { entry(macSlot)[57] = 1; });
    run("duplicate unixnu", [] { partition(31, "unixnu", 2000, 2500); });
    run("duplicate userdata", [] { partition(31, "userdata", 2000, 2500); });
    run("overlap", [] { put64(entry(androidSlot) + 40, firstMac); });
    run("gap", [] { put64(entry(androidSlot) + 40, firstMac - 2); });
    run("wrong Android start", [] { put64(entry(androidSlot) + 32, firstAndroid + 1); });
    run("moved 100 GiB volume", [] {
        put64(entry(androidSlot) + 40, firstMac - 257);
        put64(entry(macSlot) + 32, firstMac - 256);
        put64(entry(macSlot) + 40, lastMac - 256);
    });
    run("one block too small", [] { put64(entry(macSlot) + 40, lastMac - 1); });
    run("one block too large", [] { put64(entry(macSlot) + 40, lastMac + 1); });
    run("corrupt header CRC", [] { header[16] ^= 1; }, false, false);
    run("corrupt entries CRC", [] { entry(macSlot)[16] ^= 1; }, false, false);
    run("corrupt manifest hash", [] { manifest[4064] ^= 1; }, false, true, true);
    std::printf("%u/%u synthetic cases passed\n", tests - failures, tests);
    return failures ? 1 : 0;
}
