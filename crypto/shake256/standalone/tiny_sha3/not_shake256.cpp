// tiny_sha3 false-positive traps for SHAKE256: the SHA3-256 path uses the very same init.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | tiny_sha3_256_streaming | sha3_init(&ctx, 32) + sha3_final              | (SHA3-256 label; same init as shake256_init)
//   SHA3-256 | tiny_sha3_256_oneshot   | sha3(in, n, md, 32)                           | (SHA3-256 label)
//   SHAKE128 | tiny_shake128           | shake128_init + shake_xof                     | (SHAKE128 label, not SHAKE256)
// Expected NOT detected:
//   sha3_init(&ctx, 32) in tiny_sha3_256_streaming | finished with sha3_final, so SHA3-256 - not SHAKE256
//   sha3_update / sha3_ctx_t                       | shared plumbing

#include <cstddef>

#include "sha3.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> tiny_sha3_256_streaming(const std::vector<uint8_t> &in)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 32);
    sha3_update(&ctx, in.data(), in.size());
    std::vector<uint8_t> md(32);
    sha3_final(md.data(), &ctx);
    return md;
}

std::vector<uint8_t> tiny_sha3_256_oneshot(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> md(32);
    sha3(in.data(), in.size(), md.data(), 32);
    return md;
}

std::vector<uint8_t> tiny_shake128(const std::vector<uint8_t> &in)
{
    sha3_ctx_t ctx;
    shake128_init(&ctx);
    shake_update(&ctx, in.data(), in.size());
    shake_xof(&ctx);
    std::vector<uint8_t> out(32);
    shake_out(&ctx, out.data(), out.size());
    return out;
}
