// hash-library traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   SHA3 sha3; / SHA3()(text)                    | SHA3-256: the default ctor argument is Bits256 (label SHA3-256)
//   Keccak(Keccak::Keccak512)                    | pre-FIPS Keccak-512, not SHA3-512 (no LIM label)
//   Keccak keccak;                               | Keccak-256 (default Keccak256)
//   SHA3 sha3(SHA3::Bits384)                     | SHA3-384 (label SHA3-384)

#include "keccak.h"
#include "sha3.h"

#include <string>

std::string sha3_default_is_256(const std::string &text)
{
    SHA3 sha3;
    return sha3(text) + SHA3()(text);
}

std::string keccak512_explicit(const std::string &text)
{
    Keccak keccak(Keccak::Keccak512);
    return keccak(text);
}

std::string keccak_default(const std::string &text)
{
    Keccak keccak;
    return keccak(text);
}

std::string sha3_384(const std::string &text)
{
    SHA3 sha3(SHA3::Bits384);
    return sha3(text);
}
