// XKCP - the Keccak team's eXtended Keccak Code Package (CC0; also vendored as the "Keccak Code Package"/KCP).
// SHA3-256 = one-shot SHA3_256(out, in, len) from SimpleFIPS202.h, or the macro Keccak_HashInitialize_SHA3_256(&h)
// from KeccakHash.h, which expands to Keccak_HashInitialize(&h, 1088, 512, 256, 0x06). The raw call is SHA3-256 only
// with rate 1088, capacity 512, hashbitlen 256 and delimitedSuffix 0x06; with 0x01 it is Keccak-256 (Ethereum).
// NOTE: XKCP's SHA3_256 is a free C function with (output, input, len) - same identifier as Crypto++'s class
// CryptoPP::SHA3_256, Bitcoin Core's class SHA3_256, and wolfSSL's hash-type macro SHA3_256; the include decides.
// Keccak_HashUpdate takes a length in BITS.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | xkcp_oneshot            | SHA3_256(out, in, len)                                     | CryptoFunction=digest
//   SHA3-256 | xkcp_streaming          | Keccak_HashInitialize_SHA3_256(&h)                         | CryptoFunction=digest
//   SHA3-256 | xkcp_raw_parameters     | Keccak_HashInitialize(&h, 1088, 512, 256, 0x06)            | CryptoFunction=digest
// Expected NOT detected:
//   Keccak_HashUpdate / Keccak_HashFinal / Keccak_HashInstance | shared by SHA3, SHAKE and raw Keccak

#include "KeccakHash.h"
#include "SimpleFIPS202.h"

#include <string>
#include <vector>

std::vector<unsigned char> xkcp_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(32);
    SHA3_256(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}

std::vector<unsigned char> xkcp_streaming(const std::vector<std::string> &chunks)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHA3_256(&h);
    for (const auto &chunk : chunks) {
        Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(chunk.data()), chunk.size() * 8);
    }
    std::vector<unsigned char> out(32);
    Keccak_HashFinal(&h, out.data());
    return out;
}

std::vector<unsigned char> xkcp_raw_parameters(const std::string &data)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 1088, 512, 256, 0x06);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    std::vector<unsigned char> out(32);
    Keccak_HashFinal(&h, out.data());
    return out;
}
