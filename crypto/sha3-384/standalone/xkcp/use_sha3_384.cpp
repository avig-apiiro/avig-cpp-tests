// XKCP - the Keccak team's eXtended Keccak Code Package (CC0; also vendored as the "Keccak Code Package"/KCP).
// SHA3-384 = one-shot SHA3_384(out, in, len) from SimpleFIPS202.h, or the macro Keccak_HashInitialize_SHA3_384(&h)
// from KeccakHash.h, which expands to Keccak_HashInitialize(&h, 832, 768, 384, 0x06). The raw call is SHA3-384 only
// with rate 832, capacity 768, hashbitlen 384 and delimitedSuffix 0x06; with 0x01 it is Keccak-384. No SHAKE shares
// rate 832 (SHAKE128 = 1344, SHAKE256 = 1088).
// NOTE: XKCP's SHA3_384 is a free C function with (output, input, len) - same identifier as Crypto++'s class
// CryptoPP::SHA3_384 and wolfSSL's hash-type / compat macro SHA3_384; the include decides. (Bitcoin Core has only
// SHA3_256.)
// Keccak_HashUpdate takes a length in BITS.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-384 | xkcp_oneshot            | SHA3_384(out, in, len)                                     | CryptoFunction=digest
//   SHA3-384 | xkcp_streaming          | Keccak_HashInitialize_SHA3_384(&h)                         | CryptoFunction=digest
//   SHA3-384 | xkcp_raw_parameters     | Keccak_HashInitialize(&h, 832, 768, 384, 0x06)            | CryptoFunction=digest
// Expected NOT detected:
//   Keccak_HashUpdate / Keccak_HashFinal / Keccak_HashInstance | shared by SHA3, SHAKE and raw Keccak

#include "KeccakHash.h"
#include "SimpleFIPS202.h"

#include <string>
#include <vector>

std::vector<unsigned char> xkcp_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(48);
    SHA3_384(out.data(), reinterpret_cast<const unsigned char *>(data.data()), data.size());
    return out;
}

std::vector<unsigned char> xkcp_streaming(const std::vector<std::string> &chunks)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHA3_384(&h);
    for (const auto &chunk : chunks) {
        Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(chunk.data()), chunk.size() * 8);
    }
    std::vector<unsigned char> out(48);
    Keccak_HashFinal(&h, out.data());
    return out;
}

std::vector<unsigned char> xkcp_raw_parameters(const std::string &data)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 832, 768, 384, 0x06);
    Keccak_HashUpdate(&h, reinterpret_cast<const BitSequence *>(data.data()), data.size() * 8);
    std::vector<unsigned char> out(48);
    Keccak_HashFinal(&h, out.data());
    return out;
}
