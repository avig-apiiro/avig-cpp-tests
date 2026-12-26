// XKCP traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   Keccak_HashInitialize(&h, 1088, 512, 256, 0x01) | Keccak-256 (Ethereum padding) - same rate/capacity/size as SHA3-256,
//                                                     only the last argument differs
//   Keccak_HashInitialize_SHAKE256(&h)              | SHAKE256 (rate 1088 too, hashbitlen 0, suffix 0x1F)
//   SHAKE256(out, outLen, in, inLen)                | SHAKE256 one-shot
//   SHA3_512(out, in, len)                          | SHA3-512

#include "KeccakHash.h"
#include "SimpleFIPS202.h"

#include <string>
#include <vector>

std::vector<unsigned char> ethereum_keccak256(const std::string &data)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 1088, 512, 256, 0x01);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    std::vector<unsigned char> out(32);
    Keccak_HashFinal(&h, out.data());
    return out;
}

std::vector<unsigned char> shake256_streaming(const std::string &data, size_t out_len)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHAKE256(&h);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    Keccak_HashFinal(&h, nullptr);
    std::vector<unsigned char> out(out_len);
    Keccak_HashSqueeze(&h, out.data(), out_len * 8);
    return out;
}

std::vector<unsigned char> one_shots(const std::string &data)
{
    std::vector<unsigned char> out(64);
    SHAKE256(out.data(), out.size(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    SHA3_512(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}
