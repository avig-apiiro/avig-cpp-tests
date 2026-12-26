// hash-library traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   Keccak keccak; / Keccak(Keccak::Keccak256)  | pre-FIPS Keccak-256 (default Keccak256), not SHA3-256
//   SHA3 sha3(SHA3::Bits512)                     | SHA3-512 (label SHA3-512)

#include "keccak.h"
#include "sha3.h"

#include <string>

std::string keccak_default(const std::string &text)
{
    Keccak keccak;
    return keccak(text);
}

std::string keccak_explicit(const std::string &text)
{
    Keccak keccak(Keccak::Keccak256);
    return keccak(text);
}

std::string sha3_512(const std::string &text)
{
    SHA3 sha3(SHA3::Bits512);
    return sha3(text);
}
