// mjosaarinen/tiny_sha3 (MIT; "sha3.h" + sha3.c, often vendored). The digest size is a runtime BYTE count:
// SHA3-256 = sha3_init(&ctx, 32) ... sha3_final, or one-shot sha3(in, len, md, 32). The context sha3_ctx_t and
// sha3_update are shared by every size AND by SHAKE (shake256_init(c) is a macro for sha3_init(c, 32)!), so
// sha3_init(&ctx, 32) is SHA3-256 only when the function finishes with sha3_final, not shake_xof/shake_out.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | tiny_sha3_oneshot      | sha3(data, len, md, 32)                         | CryptoFunction=digest
//   SHA3-256 | tiny_sha3_streaming    | sha3_init(&ctx, 32) + sha3_final                | CryptoFunction=digest
//   SHA3-256 | tiny_sha3_constant     | sha3(..., kSha3_256Bytes) with constexpr int = 32 (needs constant propagation) | CryptoFunction=digest
// Expected NOT detected:
//   sha3_update / sha3_ctx_t      | shared by every size and by SHAKE
//   sha3_keccakf                  | the permutation

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> tiny_sha3_oneshot(const std::string &data)
{
    std::vector<unsigned char> md(32);
    sha3(data.data(), data.size(), md.data(), 32);
    return md;
}

std::vector<unsigned char> tiny_sha3_streaming(const std::vector<std::string> &chunks)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 32);
    for (const auto &chunk : chunks) {
        sha3_update(&ctx, chunk.data(), chunk.size());
    }
    std::vector<unsigned char> md(32);
    sha3_final(md.data(), &ctx);
    return md;
}

constexpr int kSha3_256Bytes = 32;

std::vector<unsigned char> tiny_sha3_constant(const std::string &data)
{
    std::vector<unsigned char> md(kSha3_256Bytes);
    sha3(data.data(), data.size(), md.data(), kSha3_256Bytes);
    return md;
}
