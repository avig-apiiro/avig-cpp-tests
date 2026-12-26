// SHA3IUF Keccak mode: the Ethereum use of this library. sha3_SetFlags(&ctx, SHA3_FLAGS_KECCAK) after sha3_Init256 (or
// sha3_HashBuffer(256, SHA3_FLAGS_KECCAK, ...)) switches the padding to the pre-FIPS 0x01 => Keccak-256, not SHA3-256.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   sha3_Init256 + sha3_SetFlags(..., SHA3_FLAGS_KECCAK) in ethereum_address_hash | Keccak-256. A rule that only sees
//                                    sha3_Init256 will report SHA3-256 here; suppress when the same function calls
//                                    sha3_SetFlags with SHA3_FLAGS_KECCAK.
//   sha3_HashBuffer(256, SHA3_FLAGS_KECCAK, ...) | Keccak-256 (flag argument decides)
//   sha3_Init384 / sha3_Init(&ctx, 512)          | SHA3-384 / SHA3-512 (their own labels)

#include <cstddef> // upstream sha3.h uses size_t without including <stddef.h>

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> ethereum_address_hash(const std::vector<unsigned char> &public_key)
{
    sha3_context ctx;
    sha3_Init256(&ctx);
    sha3_SetFlags(&ctx, SHA3_FLAGS_KECCAK);
    sha3_Update(&ctx, public_key.data(), public_key.size());
    const auto *hash = static_cast<const unsigned char *>(sha3_Finalize(&ctx));
    return {hash + 12, hash + 32};
}

std::vector<unsigned char> keccak256_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(32);
    sha3_HashBuffer(256, SHA3_FLAGS_KECCAK, data.data(), static_cast<unsigned>(data.size()), out.data(), 32);
    return out;
}

void other_sizes(sha3_context *a, sha3_context *b)
{
    sha3_Init384(a);
    sha3_Init(b, 512);
}
