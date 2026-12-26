// mjosaarinen/tiny_sha3 (MIT; vendored as "sha3.h"). SHAKE256 has no function of its own:
//   #define shake256_init(c) sha3_init(c, 32)      #define shake_update sha3_update
//   void shake_xof(sha3_ctx_t *c);                 void shake_out(sha3_ctx_t *c, void *out, size_t len);
// shake256_init is literally the SHA3-256 init. The finish call (shake_xof / shake_out instead of sha3_final) is what
// turns it into SHAKE256. Both are needed in the same function:
//   shake256_init(c) / sha3_init(c, 32) + shake_xof  -> SHAKE256
//   sha3_init(c, 32) + sha3_final / sha3(in, n, md, 32) -> SHA3-256 (not SHAKE256)
//   shake256_init(c) + sha3_final                     -> SHA3-256 at runtime (odd code; the macro name says SHAKE256 -
//                                                        reporting SHAKE256 for the macro alone is acceptable)
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | tiny_shake256_macro     | shake256_init (macro) + shake_xof / shake_out    |
//   SHAKE256 | tiny_shake256_expanded  | sha3_init(&ctx, 32) + shake_xof / shake_out      | arg 1 == 32 AND shake_xof in the function
// Expected NOT detected:
//   shake_update / sha3_update / sha3_ctx_t        | shared plumbing
//   shake_out alone (squeeze_more)                 | shared by SHAKE128 and SHAKE256; the init decides

#include <cstddef>

#include "sha3.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> tiny_shake256_macro(const std::vector<uint8_t> &in, size_t outLen)
{
    sha3_ctx_t ctx;
    shake256_init(&ctx);
    shake_update(&ctx, in.data(), in.size());
    shake_xof(&ctx);
    std::vector<uint8_t> out(outLen);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<uint8_t> tiny_shake256_expanded(const std::vector<uint8_t> &in)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 32);
    sha3_update(&ctx, in.data(), in.size());
    shake_xof(&ctx);
    std::vector<uint8_t> out(64);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

void squeeze_more(sha3_ctx_t *ctx, std::vector<uint8_t> &out)
{
    shake_out(ctx, out.data(), out.size());
}
