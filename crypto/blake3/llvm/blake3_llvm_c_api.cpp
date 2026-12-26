// Expected EncryptionAlgorithm usages:
//   BLAKE3 | llvm_c_hash        | llvm_blake3_hasher_init (+ _update, _finalize)   | CryptoFunction=digest
//   BLAKE3 | llvm_c_keyed       | llvm_blake3_hasher_init_keyed                     | CryptoFunction=mac
//   BLAKE3 | llvm_c_derive_key  | llvm_blake3_hasher_init_derive_key                | CryptoFunction unset (KDF)
//   BLAKE3 | llvm_c_derive_raw  | llvm_blake3_hasher_init_derive_key_raw            | CryptoFunction unset (KDF)
//   BLAKE3 | llvm_c_xof_seek    | llvm_blake3_hasher_init + _finalize_seek + _reset | CryptoFunction=digest
// Expected NOT detected:
//   llvm_blake3_version() / LLVM_BLAKE3_VERSION_STRING | version query
//
// LLVM's C interface (llvm-c/blake3.h): the upstream BLAKE3 C API with every symbol prefixed llvm_ / LLVM_
// ("to avoid a potential conflict with another BLAKE3 version within the same program"). Same signatures as
// blake3.h, no TBB variant. Inside LLVM's own sources llvm/lib/Support/BLAKE3/llvm_blake3_prefix.h #defines the
// unprefixed names (blake3_hasher_init -> llvm_blake3_hasher_init), so vendored LLVM trees show both spellings.

#include "llvm-c/blake3.h"

#include <array>
#include <cstdint>
#include <string_view>

std::array<uint8_t, LLVM_BLAKE3_OUT_LEN> llvm_c_hash(std::string_view data) {
    llvm_blake3_hasher hasher;
    llvm_blake3_hasher_init(&hasher);
    llvm_blake3_hasher_update(&hasher, data.data(), data.size());
    std::array<uint8_t, LLVM_BLAKE3_OUT_LEN> out{};
    llvm_blake3_hasher_finalize(&hasher, out.data(), out.size());
    return out;
}

std::array<uint8_t, 32> llvm_c_keyed(const uint8_t (&key)[LLVM_BLAKE3_KEY_LEN], std::string_view data) {
    llvm_blake3_hasher hasher;
    llvm_blake3_hasher_init_keyed(&hasher, key);
    llvm_blake3_hasher_update(&hasher, data.data(), data.size());
    std::array<uint8_t, 32> tag{};
    llvm_blake3_hasher_finalize(&hasher, tag.data(), tag.size());
    return tag;
}

std::array<uint8_t, 32> llvm_c_derive_key(std::string_view ikm) {
    llvm_blake3_hasher hasher;
    llvm_blake3_hasher_init_derive_key(&hasher, "example.org 2026-12-26 cache signing key v1");
    llvm_blake3_hasher_update(&hasher, ikm.data(), ikm.size());
    std::array<uint8_t, 32> key{};
    llvm_blake3_hasher_finalize(&hasher, key.data(), key.size());
    return key;
}

std::array<uint8_t, 32> llvm_c_derive_raw(std::string_view context, std::string_view ikm) {
    llvm_blake3_hasher hasher;
    llvm_blake3_hasher_init_derive_key_raw(&hasher, context.data(), context.size());
    llvm_blake3_hasher_update(&hasher, ikm.data(), ikm.size());
    std::array<uint8_t, 32> key{};
    llvm_blake3_hasher_finalize(&hasher, key.data(), key.size());
    return key;
}

void llvm_c_xof_seek(std::string_view seed, uint64_t offset, uint8_t *out, size_t out_len) {
    llvm_blake3_hasher hasher;
    llvm_blake3_hasher_init(&hasher);
    llvm_blake3_hasher_update(&hasher, seed.data(), seed.size());
    llvm_blake3_hasher_finalize_seek(&hasher, offset, out, out_len);
    llvm_blake3_hasher_reset(&hasher);
}
