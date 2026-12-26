// Expected EncryptionAlgorithm usages:
//   (none with label BLAKE3; SHA1 / SHA256 / MD5 below belong to their own labels)
// Expected NOT detected:
//   llvm::SHA256 / llvm::SHA1 / llvm::MD5            | other LLVM hashers with the same init/update/final shape
//   llvm::xxh3_64bits / llvm::xxHash64 / llvm::hash_value | non-cryptographic hashes
//   llvm::BLAKE3Result<32> (storage only)             | alias of std::array<uint8_t, N>; holds a digest computed elsewhere
//   llvm::codeview::GlobalTypeHashAlg::BLAKE3         | enum tag naming the algorithm of a stored hash, no hashing
//   llvm_blake3_version() / LLVM_BLAKE3_OUT_LEN       | version query / size constant
//   "BLAKE3" / "BLAKE3.16" strings                    | CAS hash-schema names in configuration / comparisons
//
// The update/final method names on an llvm hasher object are shared with SHA1/SHA256/MD5 (HashBuilder accepts any of
// them), so method-name matching must resolve the receiver's class to llvm::BLAKE3 / llvm::TruncatedBLAKE3.

#include "llvm-c/blake3.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/DebugInfo/CodeView/TypeHashing.h"
#include "llvm/Support/BLAKE3.h"
#include "llvm/Support/MD5.h"
#include "llvm/Support/SHA1.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/xxhash.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>

std::array<uint8_t, 32> sha256_not_blake3(llvm::StringRef data) {
    llvm::SHA256 hasher;
    hasher.update(data);
    return hasher.final();
}

std::array<uint8_t, 20> sha1_not_blake3(llvm::StringRef data) {
    llvm::SHA1 hasher;
    hasher.update(data);
    return hasher.final();
}

llvm::MD5::MD5Result md5_not_blake3(llvm::StringRef data) {
    llvm::MD5 hasher;
    hasher.update(data);
    llvm::MD5::MD5Result result;
    hasher.final(result);
    return result;
}

uint64_t xxh3_not_blake3(llvm::StringRef data) {
    return llvm::xxh3_64bits(data);
}

struct StoredDigest {
    llvm::BLAKE3Result<32> bytes{};
    llvm::codeview::GlobalTypeHashAlg alg = llvm::codeview::GlobalTypeHashAlg::BLAKE3;
};

bool same_digest(const StoredDigest &a, const StoredDigest &b) {
    return a.alg == b.alg && std::memcmp(a.bytes.data(), b.bytes.data(), LLVM_BLAKE3_OUT_LEN) == 0;
}

bool is_blake3_schema(llvm::StringRef schema) {
    return schema == "BLAKE3" || schema == "BLAKE3.16";
}

void print_llvm_blake3_version() {
    std::printf("%s\n", llvm_blake3_version());
}
