// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   blake3_version()                         | library version query, hashes nothing
//   BLAKE3_VERSION_STRING                    | version macro
//   BLAKE3_OUT_LEN / BLAKE3_KEY_LEN / BLAKE3_BLOCK_LEN / BLAKE3_CHUNK_LEN | size constants
//   sizeof(blake3_hasher)                    | type used for sizing only
//   HashAlgorithm::Blake3                    | user enum
//   "blake3" / "BLAKE3" / "--hash=blake3"     | configuration strings (ccache-style hash_type, multihash names, CLI flags)
//   compute_blake3_hex (declared, user-named) | user function whose name contains blake3; not a library symbol
//   blake3_digest_hex member / kBlake3Prefix  | user identifiers containing blake3
//
// Only the blake3_hasher_* functions (and blake3_hasher_update_tbb) compute BLAKE3. Everything here only mentions it.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#include "blake3.h"

enum class HashAlgorithm { Sha256, Blake2b, Blake3 };

struct ArtifactRecord {
    std::string blake3_digest_hex;
    HashAlgorithm algorithm = HashAlgorithm::Blake3;
};

constexpr std::string_view kBlake3Prefix = "blake3:";

std::string compute_blake3_hex(std::string_view data);

void print_library_info() {
    std::printf("libblake3 %s (header %s), out=%d key=%d block=%d chunk=%d state=%zu\n", blake3_version(),
                BLAKE3_VERSION_STRING, BLAKE3_OUT_LEN, BLAKE3_KEY_LEN, BLAKE3_BLOCK_LEN, BLAKE3_CHUNK_LEN,
                sizeof(blake3_hasher));
}

HashAlgorithm parse_hash_option(const char *arg) {
    if (std::strcmp(arg, "--hash=blake3") == 0 || std::strcmp(arg, "BLAKE3") == 0) {
        return HashAlgorithm::Blake3;
    }
    if (std::strcmp(arg, "--hash=blake2b") == 0) {
        return HashAlgorithm::Blake2b;
    }
    return HashAlgorithm::Sha256;
}

bool has_blake3_prefix(std::string_view digest_ref) {
    return digest_ref.substr(0, kBlake3Prefix.size()) == kBlake3Prefix;
}
