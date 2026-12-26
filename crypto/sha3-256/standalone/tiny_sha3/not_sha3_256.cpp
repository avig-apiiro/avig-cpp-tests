// tiny_sha3 traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   shake256_init(&ctx) + shake_xof + shake_out | SHAKE256 (label SHAKE256); shake256_init expands to sha3_init(c, 32)
//   sha3_init(&ctx, 32) + shake_xof + shake_out | SHAKE256 written without the macro - the init alone looks like SHA3-256;
//                                                suppress when the function calls shake_xof / shake_out
//   sha3(..., 64) / sha3_init(&ctx, 48)          | SHA3-512 / SHA3-384

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> shake256_via_macro(const std::string &data, size_t out_len)
{
    sha3_ctx_t ctx;
    shake256_init(&ctx);
    shake_update(&ctx, data.data(), data.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(out_len);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<unsigned char> shake256_spelled_out(const std::string &data, size_t out_len)
{
    sha3_ctx_t ctx;
    sha3_init(&ctx, 32);
    sha3_update(&ctx, data.data(), data.size());
    shake_xof(&ctx);
    std::vector<unsigned char> out(out_len);
    shake_out(&ctx, out.data(), out.size());
    return out;
}

std::vector<unsigned char> other_sizes(const std::string &data)
{
    std::vector<unsigned char> md(64);
    sha3(data.data(), data.size(), md.data(), 64);
    sha3_ctx_t ctx;
    sha3_init(&ctx, 48);
    return md;
}
