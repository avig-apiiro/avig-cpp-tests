// Stephan Brumme's hash-library (zlib license; sha3.h/sha3.cpp vendored widely). Global class SHA3 with
// enum Bits { Bits224, Bits256, Bits384, Bits512 }; the DEFAULT constructor argument is Bits256, so `SHA3 sha3;` is
// SHA3-256 without any "256" text. operator()(data) / add() + getHash() return a hex std::string.
// The sibling class Keccak (keccak.h) is pre-FIPS Keccak - see not_sha3_256.cpp.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | stbrumme_default_ctor    | SHA3 sha3; (default Bits256)               | CryptoFunction=digest
//   SHA3-256 | stbrumme_explicit_bits   | SHA3 sha3(SHA3::Bits256)                   | CryptoFunction=digest
//   SHA3-256 | stbrumme_temporary       | SHA3()(text) (default Bits256)             | CryptoFunction=digest
// Expected NOT detected:
//   SHA3::add / getHash / reset   | plumbing

#include "sha3.h"

#include <string>
#include <vector>

std::string stbrumme_default_ctor(const std::string &text)
{
    SHA3 sha3;
    return sha3(text);
}

std::string stbrumme_explicit_bits(const std::vector<std::string> &chunks)
{
    SHA3 sha3(SHA3::Bits256);
    for (const auto &chunk : chunks) {
        sha3.add(chunk.data(), chunk.size());
    }
    return sha3.getHash();
}

std::string stbrumme_temporary(const std::string &text)
{
    return SHA3()(text);
}
