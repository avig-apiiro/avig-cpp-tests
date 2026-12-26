// Nettle false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | nettle_shake256  | sha3_256_shake (after sha3_256_init / sha3_256_update) | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | nettle_sha3_256  | sha3_256_digest                                         | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   sha3_init (Nettle 4)       | shared init for every SHA-3/SHAKE size; the update / shake call decides

#include <nettle/sha3.h>

#include <vector>

std::vector<uint8_t> nettle_shake256(const std::vector<uint8_t> &in)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, in.size(), in.data());
    std::vector<uint8_t> out(64);
    sha3_256_shake(&ctx, out.size(), out.data());
    return out;
}

std::vector<uint8_t> nettle_sha3_256(const std::vector<uint8_t> &in)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, in.size(), in.data());
    std::vector<uint8_t> out(SHA3_256_DIGEST_SIZE);
    sha3_256_digest(&ctx, out.data());
    return out;
}
