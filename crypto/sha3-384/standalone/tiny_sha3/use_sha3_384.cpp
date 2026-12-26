// mjosaarinen/tiny_sha3 (MIT; "sha3.h" + sha3.c, often vendored). The digest size is a runtime BYTE count:
// SHA3-384 = sha3_init(&ctx, 48) ... sha3_final, or one-shot sha3(in, len, md, 48). The context sha3_ctx_t and
// sha3_update are shared by every size and by SHAKE, but unlike SHA3-256 (sha3_init(c, 32) == shake256_init(c)) the
// size 48 collides with no SHAKE macro (shake128_init = sha3_init(c, 16), shake256_init = sha3_init(c, 32)), so
// sha3_init(&ctx, 48) / sha3(..., 48) alone means SHA3-384. A hand-written SHAKE on a 48-byte init is not realistic.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-384 | tiny_sha3_oneshot      | sha3(data, len, md, 48)                         | CryptoFunction=digest
//   SHA3-384 | tiny_sha3_streaming    | sha3_init(&ctx, 48) + sha3_final                | CryptoFunction=digest
//   SHA3-384 | tiny_sha3_constant     | sha3(..., kSha3_384Bytes) with constexpr int = 48 (needs constant propagation) | CryptoFunction=digest
// Expected NOT detected:
//   sha3_update / sha3_ctx_t      | shared by every size and by SHAKE
//   sha3_keccakf                  | the permutation

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> tiny_sha3_oneshot(const std::string &data)
{
    std::vector<unsigned char> md(48);
    sha3(data.data(), data.size(), md.data(), 48);
    return md;
}

std::vector<unsigned char> tiny_sha3_streaming(const std::vector<std::string> &chunks)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 48);
    for (const auto &chunk : chunks) {
        sha3_update(&ctx, chunk.data(), chunk.size());
    }
    std::vector<unsigned char> md(48);
    sha3_final(md.data(), &ctx);
    return md;
}

constexpr int kSha3_384Bytes = 48;

std::vector<unsigned char> tiny_sha3_constant(const std::string &data)
{
    std::vector<unsigned char> md(kSha3_384Bytes);
    sha3(data.data(), data.size(), md.data(), kSha3_384Bytes);
    return md;
}
