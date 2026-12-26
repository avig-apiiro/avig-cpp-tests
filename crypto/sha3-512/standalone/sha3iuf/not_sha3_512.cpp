// SHA3IUF Keccak mode (the Ethereum use of this library; Keccak-512 is the Ethash cache hash). sha3_SetFlags(&ctx,
// SHA3_FLAGS_KECCAK) after sha3_Init512 (or sha3_HashBuffer(512, SHA3_FLAGS_KECCAK, ...)) switches the padding to the
// pre-FIPS 0x01 => Keccak-512, not SHA3-512.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   sha3_Init512 + sha3_SetFlags(..., SHA3_FLAGS_KECCAK) in keccak512_seed_hash | Keccak-512. A rule that only sees
//                                    sha3_Init512 will report SHA3-512 here; suppress when the same function calls
//                                    sha3_SetFlags with SHA3_FLAGS_KECCAK.
//   sha3_HashBuffer(512, SHA3_FLAGS_KECCAK, ...) | Keccak-512 (flag argument decides)
//   sha3_Init384 / sha3_Init(&ctx, 256)          | SHA3-384 / SHA3-256 (their own labels)

#include <cstddef> // upstream sha3.h uses size_t without including <stddef.h>

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> keccak512_seed_hash(const std::vector<unsigned char> &public_key)
{
    sha3_context ctx;
    sha3_Init512(&ctx);
    sha3_SetFlags(&ctx, SHA3_FLAGS_KECCAK);
    sha3_Update(&ctx, public_key.data(), public_key.size());
    const auto *hash = static_cast<const unsigned char *>(sha3_Finalize(&ctx));
    return {hash, hash + 64};
}

std::vector<unsigned char> keccak512_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(64);
    sha3_HashBuffer(512, SHA3_FLAGS_KECCAK, data.data(), static_cast<unsigned>(data.size()), out.data(), 64);
    return out;
}

void other_sizes(sha3_context *a, sha3_context *b)
{
    sha3_Init384(a);
    sha3_Init(b, 256);
}
