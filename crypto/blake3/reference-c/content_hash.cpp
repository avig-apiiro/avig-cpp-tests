// Expected EncryptionAlgorithm usages:
//   BLAKE3 | ContentHash::ContentHash()                  | blake3_hasher_init (member init in a constructor)  | CryptoFunction=digest
//   BLAKE3 | ContentHash::ContentHash(const key&)        | blake3_hasher_init_keyed                           | CryptoFunction=mac
//   BLAKE3 | ContentHash::hash                           | blake3_hasher_update (no init in this function)    | CryptoFunction=digest
//   BLAKE3 | ContentHash::digest                         | blake3_hasher_finalize (no init in this function)  | CryptoFunction=digest
// Expected NOT detected:
//   ContentHash / ContentHash::Digest  | user wrapper type; the BLAKE3 signal is the blake3_* calls inside it
//
// Every blake3_hasher_* function is BLAKE3-only, so update/finalize alone still identify BLAKE3 in functions that
// never call an init (the hasher was initialized in another member function).

#include "content_hash.h"

ContentHash::ContentHash() {
    blake3_hasher_init(&m_hasher);
}

ContentHash::ContentHash(const std::array<uint8_t, BLAKE3_KEY_LEN> &key) {
    blake3_hasher_init_keyed(&m_hasher, key.data());
}

ContentHash &ContentHash::hash(std::string_view data) {
    blake3_hasher_update(&m_hasher, data.data(), data.size());
    return *this;
}

ContentHash::Digest ContentHash::digest() const {
    Digest out{};
    blake3_hasher_finalize(&m_hasher, out.data(), out.size());
    return out;
}
