// Stephan Brumme's hash-library (zlib license; sha3.h/sha3.cpp vendored widely). Global class SHA3 with
// enum Bits { Bits224, Bits256, Bits384, Bits512 }. SHA3-384 needs the explicit SHA3::Bits384 constructor argument:
// the DEFAULT is Bits256, so `SHA3 sha3;` is SHA3-256, not SHA3-384 (see not_sha3_384.cpp). The enumerator value is
// 384 (Bits384 = 384), so a cast int 384 also works. operator()(data) / add() + getHash() return a hex std::string.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-384 | stbrumme_explicit_bits   | SHA3 sha3(SHA3::Bits384)                   | CryptoFunction=digest
//   SHA3-384 | stbrumme_temporary       | SHA3(SHA3::Bits384)(text)                  | CryptoFunction=digest
//   SHA3-384 | Sha3Fingerprint member   | sha3_{SHA3::Bits384}                       | CryptoFunction=digest
// Expected NOT detected:
//   SHA3::add / getHash / reset   | plumbing

#include "sha3.h"

#include <string>
#include <vector>

std::string stbrumme_explicit_bits(const std::vector<std::string> &chunks)
{
    SHA3 sha3(SHA3::Bits384);
    for (const auto &chunk : chunks) {
        sha3.add(chunk.data(), chunk.size());
    }
    return sha3.getHash();
}

std::string stbrumme_temporary(const std::string &text)
{
    return SHA3(SHA3::Bits384)(text);
}

class Sha3Fingerprint
{
public:
    void feed(const std::string &chunk) { sha3_.add(chunk.data(), chunk.size()); }
    std::string hex() { return sha3_.getHash(); }

private:
    SHA3 sha3_{SHA3::Bits384};
};
