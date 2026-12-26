// mjosaarinen/tiny_sha3 (MIT; "sha3.h" + sha3.c, often vendored). The digest size is a runtime BYTE count:
// SHA3-512 = sha3_init(&ctx, 64) ... sha3_final, or one-shot sha3(in, len, md, 64). The context sha3_ctx_t and
// sha3_update are shared by every size and by SHAKE. Unlike SHA3-256 (where shake256_init(c) is a macro for
// sha3_init(c, 32)), no SHAKE macro expands to size 64: shake128_init = sha3_init(c, 16), shake256_init = sha3_init(c, 32).
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | tiny_sha3_oneshot      | sha3(data, len, md, 64)                         | CryptoFunction=digest
//   SHA3-512 | tiny_sha3_streaming    | sha3_init(&ctx, 64) + sha3_final                | CryptoFunction=digest
//   SHA3-512 | tiny_sha3_constant     | sha3(..., kSha3_512Bytes) with constexpr int = 64 (needs constant propagation) | CryptoFunction=digest
// Expected NOT detected:
//   sha3_update / sha3_ctx_t      | shared by every size and by SHAKE
//   sha3_keccakf                  | the permutation

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> tiny_sha3_oneshot(const std::string &data)
{
    std::vector<unsigned char> md(64);
    sha3(data.data(), data.size(), md.data(), 64);
    return md;
}

std::vector<unsigned char> tiny_sha3_streaming(const std::vector<std::string> &chunks)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 64);
    for (const auto &chunk : chunks) {
        sha3_update(&ctx, chunk.data(), chunk.size());
    }
    std::vector<unsigned char> md(64);
    sha3_final(md.data(), &ctx);
    return md;
}

constexpr int kSha3_512Bytes = 64;

std::vector<unsigned char> tiny_sha3_constant(const std::string &data)
{
    std::vector<unsigned char> md(kSha3_512Bytes);
    sha3(data.data(), data.size(), md.data(), kSha3_512Bytes);
    return md;
}
