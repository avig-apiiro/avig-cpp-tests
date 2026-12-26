// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   sph_blake256_init / sph_blake256 / sph_blake256_close | original BLAKE-256 (SHA-3 finalist, 2008), not BLAKE3
//   sph_blake512_init / sph_blake512 / sph_blake512_close | original BLAKE-512
//   sph_blake256_context                                  | original BLAKE context type
//   blake256_hash (user wrapper, Decred-style name)        | original BLAKE-256 (Decred / cryptocurrency miners)
//
// sphlib ("sph_blake.h", vendored by cpuminer forks and many coin daemons) implements the original BLAKE family.
// A pattern such as `(?i)blake` or `blake\d*` would match these; BLAKE3 symbols always contain "blake3".
// sph_blake.h / sph_types.h are copies from tpruvot/cpuminer-multi (sha3/).

#include <cstddef>
#include <cstdint>
#include <string_view>

extern "C" {
#include "sph_blake.h"
}

void blake256_hash(std::string_view data, uint8_t out[32]) {
    sph_blake256_context ctx;
    sph_blake256_init(&ctx);
    sph_blake256(&ctx, data.data(), data.size());
    sph_blake256_close(&ctx, out);
}

void blake512_hash(std::string_view data, uint8_t out[64]) {
    sph_blake512_context ctx;
    sph_blake512_init(&ctx);
    sph_blake512(&ctx, data.data(), data.size());
    sph_blake512_close(&ctx, out);
}
