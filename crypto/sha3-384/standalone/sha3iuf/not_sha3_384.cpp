// SHA3IUF traps. sha3_SetFlags(&ctx, SHA3_FLAGS_KECCAK) after sha3_Init384 (or sha3_HashBuffer(384, SHA3_FLAGS_KECCAK,
// ...)) switches the padding to the pre-FIPS 0x01 => Keccak-384, not SHA3-384. Keccak-384 is rare (Ethereum uses
// Keccak-256), but the flag works for every size.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   sha3_Init384 + sha3_SetFlags(..., SHA3_FLAGS_KECCAK) in keccak384_streaming | Keccak-384. A rule that only sees
//                                    sha3_Init384 will report SHA3-384 here; suppress when the same function calls
//                                    sha3_SetFlags with SHA3_FLAGS_KECCAK.
//   sha3_HashBuffer(384, SHA3_FLAGS_KECCAK, ...) | Keccak-384 (flag argument decides)
//   sha3_Init256 / sha3_Init(&ctx, 512)          | SHA3-256 / SHA3-512 (their own labels)

#include <cstddef> // upstream sha3.h uses size_t without including <stddef.h>

#include "sha3.h"

#include <string>
#include <vector>

std::vector<unsigned char> keccak384_streaming(const std::string &data)
{
    sha3_context ctx;
    sha3_Init384(&ctx);
    sha3_SetFlags(&ctx, SHA3_FLAGS_KECCAK);
    sha3_Update(&ctx, data.data(), data.size());
    const auto *hash = static_cast<const unsigned char *>(sha3_Finalize(&ctx));
    return {hash, hash + 48};
}

std::vector<unsigned char> keccak384_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(48);
    sha3_HashBuffer(384, SHA3_FLAGS_KECCAK, data.data(), static_cast<unsigned>(data.size()), out.data(), 48);
    return out;
}

void other_sizes(sha3_context *a, sha3_context *b)
{
    sha3_Init256(a);
    sha3_Init(b, 512);
}
