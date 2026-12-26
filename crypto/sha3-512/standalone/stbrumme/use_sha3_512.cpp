// Stephan Brumme's hash-library (zlib license; sha3.h/sha3.cpp vendored widely). Global class SHA3 with
// enum Bits { Bits224 = 224, Bits256 = 256, Bits384 = 384, Bits512 = 512 }; the DEFAULT constructor argument is
// Bits256, so SHA3-512 always needs the explicit SHA3::Bits512 (a bare `SHA3 sha3;` is SHA3-256 - see
// not_sha3_512.cpp). operator()(data) / add() + getHash() return a hex std::string.
// The sibling class Keccak (keccak.h) is pre-FIPS Keccak - see not_sha3_512.cpp.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | stbrumme_explicit_bits   | SHA3 sha3(SHA3::Bits512)                   | CryptoFunction=digest
//   SHA3-512 | stbrumme_temporary       | SHA3(SHA3::Bits512)(text)                  | CryptoFunction=digest
//   SHA3-512 | stbrumme_member (ctor)   | hasher_{SHA3::Bits512} member initializer  | CryptoFunction=digest
// Expected NOT detected:
//   SHA3::add / getHash / reset   | plumbing

#include "sha3.h"

#include <string>
#include <vector>

std::string stbrumme_explicit_bits(const std::vector<std::string> &chunks)
{
    SHA3 sha3(SHA3::Bits512);
    for (const auto &chunk : chunks) {
        sha3.add(chunk.data(), chunk.size());
    }
    return sha3.getHash();
}

std::string stbrumme_temporary(const std::string &text)
{
    return SHA3(SHA3::Bits512)(text);
}

class stbrumme_member
{
public:
    std::string digest(const std::string &text) { return hasher_(text); }

private:
    SHA3 hasher_{SHA3::Bits512};
};
