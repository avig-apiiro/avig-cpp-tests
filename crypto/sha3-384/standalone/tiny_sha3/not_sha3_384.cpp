// tiny_sha3 traps. The size argument is in BYTES: 48 is SHA3-384; 32 / 64 are SHA3-256 / SHA3-512 (and 32 is also
// shake256_init). A rule reading the argument as bits ("384") never matches tiny_sha3.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   shake256_init(&ctx) + shake_out(.., 48)  | SHAKE256 with a 48-byte output (label SHAKE256); expands to sha3_init(c, 32)
//   sha3(..., 32) / sha3_init(&ctx, 64)      | SHA3-256 / SHA3-512
//   sha3(..., 384)                           | bits passed where bytes are expected - upstream sha3_init does not validate
//                                              mdlen and sets rate = 200 - 2 * 384 (negative): broken code, not SHA3-384

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> shake256_48(const std::string &data)
{
    sha3_ctx_t ctx;
    shake256_init(&ctx);
    shake_update(&ctx, data.data(), data.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(48);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<unsigned char> other_sizes(const std::string &data)
{
    std::vector<unsigned char> md(64);
    sha3(data.data(), data.size(), md.data(), 32);
    sha3_ctx_t ctx;
    sha3_init(&ctx, 64);
    return md;
}

std::vector<unsigned char> bits_instead_of_bytes(const std::string &data)
{
    std::vector<unsigned char> md(384);
    sha3(data.data(), data.size(), md.data(), 384);
    return md;
}
