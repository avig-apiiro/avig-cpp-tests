// tiny_sha3 false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | tiny_shake256         | shake256_init + shake_xof                    | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | tiny_sha3_256         | sha3(in, len, md, 32)                        | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   sha3_init(&ctx, 16) + sha3_final (tiny_sha3_128_fixed) | non-standard fixed-output "SHA3-128" (no SHAKE finish call)
//   sha3(in, len, md, 16)                                  | same, one-shot

#include <cstddef>

#include "sha3.h"

#include <vector>

std::vector<unsigned char> tiny_shake256(const std::vector<unsigned char> &in)
{
    sha3_ctx_t ctx;
    shake256_init(&ctx);
    shake_update(&ctx, in.data(), in.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(64);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<unsigned char> tiny_sha3_256(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> md(32);
    sha3(in.data(), in.size(), md.data(), 32);
    return md;
}

std::vector<unsigned char> tiny_sha3_128_fixed(const std::vector<unsigned char> &in)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 16);
    sha3_update(&ctx, in.data(), in.size());
    std::vector<unsigned char> md(16);
    sha3_final(md.data(), &ctx);
    sha3(in.data(), in.size(), md.data(), 16);
    return md;
}
