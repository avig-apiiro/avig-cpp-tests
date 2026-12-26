// mjosaarinen/tiny_sha3 (MIT; vendored as "sha3.h"). SHAKE128 has no function of its own:
//   #define shake128_init(c) sha3_init(c, 16)      #define shake_update sha3_update
//   void shake_xof(sha3_ctx_t *c);                 void shake_out(sha3_ctx_t *c, void *out, size_t len);
// The init call (shake128_init, or sha3_init with mdlen 16) picks the 128-bit capacity, and the finish call
// (shake_xof / shake_out instead of sha3_final) turns it into SHAKE. Both are needed in the same function:
//   sha3_init(c, 16) + shake_xof  -> SHAKE128
//   sha3_init(c, 16) + sha3_final -> a non-standard "SHA3-128" (no LIM label)
//   shake256_init(c) / sha3_init(c, 32) + shake_xof -> SHAKE256 (and sha3_init(c, 32) + sha3_final -> SHA3-256)
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | tiny_shake128_macro     | shake128_init (macro) + shake_xof / shake_out    |
//   SHAKE128 | tiny_shake128_expanded  | sha3_init(&ctx, 16) + shake_xof / shake_out      | arg 1 == 16 AND shake_xof in the function
// Expected NOT detected:
//   shake_update / sha3_update / sha3_ctx_t        | shared plumbing
//   shake_xof / shake_out alone (squeeze_more)     | shared by SHAKE128 and SHAKE256; the init decides

#include <cstddef>

#include "sha3.h"

#include <vector>

std::vector<unsigned char> tiny_shake128_macro(const std::vector<unsigned char> &in, size_t outLen)
{
    sha3_ctx_t ctx;
    shake128_init(&ctx);
    shake_update(&ctx, in.data(), in.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(outLen);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<unsigned char> tiny_shake128_expanded(const std::vector<unsigned char> &in)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 16);
    sha3_update(&ctx, in.data(), in.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(32);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

void squeeze_more(sha3_ctx_t *ctx, std::vector<unsigned char> &out)
{
    shake_out(ctx, out.data(), out.size());
}
