// hash-library traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   SHA3 sha3; / SHA3()(text)                    | default constructor = SHA3::Bits256 => SHA3-256 (label SHA3-256)
//   Keccak keccak(Keccak::Keccak384)             | pre-FIPS Keccak-384, not SHA3-384 (no LIM label)
//   SHA3 sha3(SHA3::Bits512)                     | SHA3-512 (label SHA3-512)

#include "keccak.h"
#include "sha3.h"

#include <string>

std::string sha3_default_is_256(const std::string &text)
{
    SHA3 sha3;
    return sha3(text) + SHA3()(text);
}

std::string keccak384(const std::string &text)
{
    Keccak keccak(Keccak::Keccak384);
    return keccak(text);
}

std::string sha3_512(const std::string &text)
{
    SHA3 sha3(SHA3::Bits512);
    return sha3(text);
}
