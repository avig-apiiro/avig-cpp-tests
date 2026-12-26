// Nettle (checked against local 4.0 headers, 3.10 and 3.9.1 sha3.h). SHAKE256 shares the SHA3-256 context, init and
// update: sha3_256_init + sha3_256_update, then
//   sha3_256_shake        (one final squeeze, any length; Nettle 3.6+)            => SHAKE256
//   sha3_256_shake_output (incremental squeeze, callable repeatedly; Nettle 3.10+) => SHAKE256
//   sha3_256_digest       (fixed 32-byte digest)                                   => SHA3-256, NOT SHAKE256
// So ONLY the finishing call decides; sha3_256_init / sha3_256_update / struct sha3_256_ctx must not be labeled
// SHAKE256 by themselves (they are SHA3-256 unless a shake call follows on the same ctx).
// Nettle 3.x: struct sha3_256_ctx + real function sha3_256_init. Nettle 4.0: `#define sha3_256_ctx sha3_ctx` and
// `#define sha3_256_init sha3_init` (one init shared by all SHA-3 sizes). Public names are macros for nettle_*
// (`#define sha3_256_shake nettle_sha3_256_shake`); source code uses the short names. No struct nettle_hash for
// SHAKE256 in nettle-meta.h. No cSHAKE / KMAC in Nettle.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | nettle_shake256_oneshot     | sha3_256_shake                          | output length = arg 1
//   SHAKE256 | nettle_shake256_incremental | sha3_256_shake_output (called twice)    | Nettle 3.10+
//   SHAKE256 | nettle_shake256_prefixed    | nettle_sha3_256_shake (expanded name)   |
// Expected NOT detected:
//   sha3_256_init / sha3_256_update / struct sha3_256_ctx (in all functions) | shared with SHA3-256; the finish call decides
//   SHA3_256_BLOCK_SIZE                                                     | constant

#include <nettle/sha3.h>

#include <string>
#include <vector>

std::vector<uint8_t> nettle_shake256_oneshot(const std::string &data, size_t outLen)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(outLen);
    sha3_256_shake(&ctx, out.size(), out.data());
    return out;
}

std::vector<uint8_t> nettle_shake256_incremental(const std::string &seed)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, seed.size(), reinterpret_cast<const uint8_t *>(seed.data()));
    std::vector<uint8_t> out(2 * SHA3_256_BLOCK_SIZE);
    sha3_256_shake_output(&ctx, SHA3_256_BLOCK_SIZE, out.data());
    sha3_256_shake_output(&ctx, SHA3_256_BLOCK_SIZE, out.data() + SHA3_256_BLOCK_SIZE);
    return out;
}

std::vector<uint8_t> nettle_shake256_prefixed(const std::string &data)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(64);
    nettle_sha3_256_shake(&ctx, out.size(), out.data());
    return out;
}
