// tiny_sha3 traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   shake256_init(&ctx) + shake_xof + shake_out, 64 bytes out | SHAKE256 with a 512-bit output (label SHAKE256);
//                                                shake256_init expands to sha3_init(c, 32), not 64
//   sha3(..., 32) / sha3_init(&ctx, 48)          | SHA3-256 / SHA3-384

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> shake256_512_bits(const std::string &data)
{
    sha3_ctx_t ctx;
    shake256_init(&ctx);
    shake_update(&ctx, data.data(), data.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(64);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<unsigned char> other_sizes(const std::string &data)
{
    std::vector<unsigned char> md(32);
    sha3(data.data(), data.size(), md.data(), 32);
    sha3_ctx_t ctx;
    sha3_init(&ctx, 48);
    return md;
}
