// Nettle 3.10+ (checked against local 4.0 headers and 3.10 sha3.h). SHAKE128 functions in nettle/sha3.h:
//   sha3_128_init, sha3_128_update, sha3_128_shake (one final squeeze), sha3_128_shake_output (incremental squeeze).
// Nettle 3.10: struct sha3_128_ctx + real function sha3_128_init. Nettle 4.0: `#define sha3_128_ctx sha3_ctx` and
// `#define sha3_128_init sha3_init` (one init shared by all SHA-3 sizes). There is no SHA3-128, so unlike SHAKE256
// (which shares sha3_256_update with SHA3-256) every sha3_128_* name means SHAKE128. Nettle < 3.10 has no SHAKE128.
// Output length = the length argument of sha3_128_shake / sha3_128_shake_output. No cSHAKE / KMAC in Nettle.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | nettle_shake128_oneshot     | sha3_128_init, sha3_128_update, sha3_128_shake         |
//   SHAKE128 | nettle_shake128_incremental | sha3_128_update, sha3_128_shake_output                  | (init via shared ctx)
// Expected NOT detected:
//   struct sha3_128_ctx (type)              | type only; optional
//   SHA3_128_BLOCK_SIZE / SHA3_128_DIGEST_SIZE | constants

#include <nettle/sha3.h>

#include <vector>

std::vector<uint8_t> nettle_shake128_oneshot(const std::vector<uint8_t> &in, size_t outLen)
{
    struct sha3_128_ctx ctx;
    sha3_128_init(&ctx);
    sha3_128_update(&ctx, in.size(), in.data());
    std::vector<uint8_t> out(outLen);
    sha3_128_shake(&ctx, out.size(), out.data());
    return out;
}

std::vector<uint8_t> nettle_shake128_incremental(struct sha3_128_ctx *ctx, const std::vector<uint8_t> &in)
{
    sha3_128_update(ctx, in.size(), in.data());
    std::vector<uint8_t> out(2 * SHA3_128_BLOCK_SIZE);
    sha3_128_shake_output(ctx, SHA3_128_BLOCK_SIZE, out.data());
    sha3_128_shake_output(ctx, SHA3_128_BLOCK_SIZE, out.data() + SHA3_128_BLOCK_SIZE);
    return out;
}
