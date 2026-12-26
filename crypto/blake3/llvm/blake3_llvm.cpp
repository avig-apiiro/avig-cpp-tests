// Expected EncryptionAlgorithm usages:
//   BLAKE3 | blake3_one_shot            | llvm::BLAKE3::hash (static, default 32 bytes)                 | CryptoFunction=digest
//   BLAKE3 | blake3_one_shot_truncated  | llvm::BLAKE3::hash<8> (explicit template arg = output bytes)  | CryptoFunction=digest
//   BLAKE3 | blake3_incremental         | llvm::BLAKE3 local (ctor) + update / final                    | CryptoFunction=digest
//   BLAKE3 | blake3_result_reuse        | llvm::BLAKE3 local + init / result<16>                        | CryptoFunction=digest
//   BLAKE3 | blake3_truncated_class     | llvm::TruncatedBLAKE3<16> local                               | CryptoFunction=digest
//   BLAKE3 | blake3_hash_builder        | llvm::HashBuilder<llvm::TruncatedBLAKE3<8>, ...> (template arg)| CryptoFunction=digest
//   BLAKE3 | blake3_via_alias           | using ObjectHasher = llvm::BLAKE3; ObjectHasher::hash          | CryptoFunction=digest
//   BLAKE3 | blake3_heap                | std::make_unique<llvm::BLAKE3>()                               | CryptoFunction=digest
//   BLAKE3 | blake3_auto                | auto hasher = llvm::BLAKE3();                                  | CryptoFunction=digest
//   BLAKE3 | ContentDigester (members)  | llvm::BLAKE3 data member; update / final in member functions  | CryptoFunction=digest
//   BLAKE3 | blake3_unqualified         | BLAKE3 under `using namespace llvm;`                           | CryptoFunction=digest
// Expected NOT detected:
//   llvm::BLAKE3Result<N>          | std::array alias used as storage only (see not_blake3.cpp)
//   LLVM_BLAKE3_OUT_LEN            | size constant
//
// LLVM's C++ wrapper (llvm/Support/BLAKE3.h, LLVM 15+; checked 19.1.7 and main 2026-12). Class llvm::BLAKE3: ctor
// calls init(); init(), update(ArrayRef<uint8_t>) / update(StringRef), final<N>() / final(Result&), result<N>(),
// static hash<N>(ArrayRef<uint8_t>). llvm::TruncatedBLAKE3<N> fixes N at class level (for HashBuilder). Output length N
// defaults to LLVM_BLAKE3_OUT_LEN (32) and lives in the template argument. Keyed mode (init_keyed) only since LLVM 23 -
// see blake3_llvm_keyed.cpp. No derive_key in the C++ wrapper (only the llvm_blake3_* C API).

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/BLAKE3.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/HashBuilder.h"

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

llvm::BLAKE3Result<> blake3_one_shot(llvm::ArrayRef<uint8_t> data) {
    return llvm::BLAKE3::hash(data);
}

uint64_t blake3_one_shot_truncated(llvm::ArrayRef<uint8_t> data) {
    auto bytes = llvm::BLAKE3::hash<8>(data);
    return llvm::support::endian::read64le(bytes.data());
}

llvm::BLAKE3Result<32> blake3_incremental(const std::vector<std::string> &parts) {
    llvm::BLAKE3 hasher;
    for (const auto &part : parts) {
        hasher.update(llvm::StringRef(part));
    }
    llvm::BLAKE3Result<32> out;
    hasher.final(out);
    return out;
}

llvm::BLAKE3Result<16> blake3_result_reuse(llvm::StringRef first, llvm::StringRef second) {
    llvm::BLAKE3 hasher;
    hasher.update(first);
    (void)hasher.result<16>();
    hasher.init();
    hasher.update(second);
    return hasher.result<16>();
}

llvm::BLAKE3Result<16> blake3_truncated_class(llvm::StringRef data) {
    llvm::TruncatedBLAKE3<16> hasher;
    hasher.update(data);
    return hasher.final();
}

uint64_t blake3_hash_builder(llvm::StringRef name, uint32_t version) {
    llvm::HashBuilder<llvm::TruncatedBLAKE3<8>, llvm::endianness::little> builder;
    builder.add(name);
    builder.add(version);
    auto bytes = builder.final();
    return llvm::support::endian::read64le(bytes.data());
}

using ObjectHasher = llvm::BLAKE3;

llvm::BLAKE3Result<> blake3_via_alias(llvm::ArrayRef<uint8_t> object) {
    return ObjectHasher::hash(object);
}

llvm::BLAKE3Result<> blake3_heap(llvm::StringRef data) {
    auto hasher = std::make_unique<llvm::BLAKE3>();
    hasher->update(data);
    return hasher->final();
}

llvm::BLAKE3Result<> blake3_auto(llvm::StringRef data) {
    auto hasher = llvm::BLAKE3();
    hasher.update(data);
    return hasher.final();
}

class ContentDigester {
public:
    void add(llvm::StringRef chunk) { hasher_.update(chunk); }
    llvm::BLAKE3Result<> digest() { return hasher_.final(); }

private:
    llvm::BLAKE3 hasher_;
};

namespace unqualified {
using namespace llvm;

BLAKE3Result<> blake3_unqualified(StringRef data) {
    BLAKE3 hasher;
    hasher.update(data);
    return hasher.final();
}
}  // namespace unqualified
