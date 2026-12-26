// XKCP traps.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   Keccak_HashInitialize(&h, 576, 1024, 512, 0x01) | Keccak-512 (pre-FIPS padding) - same rate/capacity/size as SHA3-512,
//                                                     only the last argument differs
//   Keccak_HashInitialize_SHAKE256(&h)              | SHAKE256 (rate 1088, hashbitlen 0, suffix 0x1F) - read 64 bytes here, still SHAKE256
//   SHAKE256(out, outLen, in, inLen)                | SHAKE256 one-shot
//   SHA3_256(out, in, len)                          | SHA3-256

#include "KeccakHash.h"
#include "SimpleFIPS202.h"

#include <string>
#include <vector>

std::vector<unsigned char> keccak512_raw(const std::string &data)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 576, 1024, 512, 0x01);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    std::vector<unsigned char> out(64);
    Keccak_HashFinal(&h, out.data());
    return out;
}

std::vector<unsigned char> shake256_streaming(const std::string &data)
{
    const size_t out_len = 64;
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
    SHA3_256(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}
