// XKCP traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   Keccak_HashInitialize(&h, 832, 768, 384, 0x01) | Keccak-384 (pre-FIPS padding) - same rate/capacity/size as
//                                                    SHA3-384, only the last argument differs
//   SHAKE256(out, 48, in, inLen)                    | SHAKE256 with a 48-byte output (label SHAKE256)
//   Keccak_HashInitialize_SHA3_256 / SHA3_512(...)  | SHA3-256 / SHA3-512

#include "KeccakHash.h"
#include "SimpleFIPS202.h"

#include <string>
#include <vector>

std::vector<unsigned char> keccak384(const std::string &data)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 832, 768, 384, 0x01);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    std::vector<unsigned char> out(48);
    Keccak_HashFinal(&h, out.data());
    return out;
}

std::vector<unsigned char> shake256_48(const std::string &data)
{
    std::vector<unsigned char> out(48);
    SHAKE256(out.data(), out.size(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}

std::vector<unsigned char> other_sizes(const std::string &data)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHA3_256(&h);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    std::vector<unsigned char> out(64);
    Keccak_HashFinal(&h, out.data());
    SHA3_512(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}
