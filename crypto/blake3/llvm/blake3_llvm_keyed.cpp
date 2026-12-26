// Expected EncryptionAlgorithm usages:
//   BLAKE3 | blake3_keyed_tag | llvm::BLAKE3::init_keyed (on an llvm::BLAKE3 local) | CryptoFunction=mac (keyed hash, 32-byte key)
// Expected NOT detected:
//   (none)
//
// llvm::BLAKE3::init_keyed(ArrayRef<uint8_t> Key) was added on LLVM main in 2026-03 (commit b1036aded3, PR #185939),
// first released in LLVM 23 (present on release/23.x, absent on release/22.x). It calls llvm_blake3_hasher_init_keyed; the key must be 32 bytes (not checked).

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/BLAKE3.h"

#include <array>
#include <cstdint>

llvm::BLAKE3Result<> blake3_keyed_tag(const std::array<uint8_t, LLVM_BLAKE3_KEY_LEN> &key, llvm::StringRef message) {
    llvm::BLAKE3 hasher;
    hasher.init_keyed(key);
    hasher.update(message);
    return hasher.final();
}
