// Expected EncryptionAlgorithm usages:
//   (none in this header - it only declares a blake3_hasher member; the calls are in content_hash.cpp)
// Expected NOT detected:
//   blake3_hasher m_hasher              | member declaration only
//   BLAKE3_OUT_LEN in std::array<...>   | size constant
//
// The shape ccache uses (src/ccache/hash.hpp / hash.cpp): a C++ wrapper class owns a blake3_hasher member, the
// constructor calls blake3_hasher_init, and update / digest live in separate member functions.

#pragma once

#include <array>
#include <cstdint>
#include <string_view>

#include <blake3.h>

class ContentHash {
public:
    using Digest = std::array<uint8_t, BLAKE3_OUT_LEN>;

    ContentHash();
    explicit ContentHash(const std::array<uint8_t, BLAKE3_KEY_LEN> &key);

    ContentHash &hash(std::string_view data);
    Digest digest() const;

private:
    blake3_hasher m_hasher;
};
