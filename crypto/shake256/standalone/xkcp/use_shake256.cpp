// XKCP (Keccak team reference/optimized code, CC0; also vendored as "KeccakHash.h" / "SimpleFIPS202.h" /
// "SP800-185.h", often under XKCP/ or libkeccak). Lengths in KeccakHash / SP800-185 are in BITS.
//   SimpleFIPS202: SHAKE256(out, outByteLen, in, inByteLen) - name decides.
//   KeccakHash:    macro Keccak_HashInitialize_SHAKE256(&h) = Keccak_HashInitialize(&h, 1088, 512, 0, 0x1F);
//                  Keccak_HashUpdate / Keccak_HashFinal / Keccak_HashSqueeze and Keccak_HashInstance are shared with
//                  SHAKE128 / SHA3-* - only the init decides. Raw init: rate 1088 + capacity 512 + hashbitlen 0 +
//                  suffix 0x1F. Rate 1088 / capacity 512 is ALSO SHA3-256 (hashbitlen 256, suffix 0x06) and Keccak-256
//                  (suffix 0x01): the suffix (arg 4) is what makes it SHAKE256.
//   SP800-185:     cSHAKE256 / cSHAKE256_Initialize (+ _Update / _Final / _Squeeze). Labeled SHAKE256 (Go precedent:
//                  NewCSHAKE256 / NewCShake256 are in Go.GoShake256CryptographyAlgorithm.json).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | xkcp_shake256_oneshot     | SHAKE256(out, outLen, in, inLen)                             |
//   SHAKE256 | xkcp_shake256_streaming   | Keccak_HashInitialize_SHAKE256                               |
//   SHAKE256 | xkcp_shake256_raw_init    | Keccak_HashInitialize(&h, 1088, 512, 0, 0x1F)                | args 1,2,4 decide
//   SHAKE256 | xkcp_cshake256_oneshot    | cSHAKE256                                                    | cSHAKE256
//   SHAKE256 | xkcp_cshake256_streaming  | cSHAKE256_Initialize (+ cSHAKE256_Update / _Squeeze)         | cSHAKE256
// Expected NOT detected:
//   Keccak_HashUpdate / Keccak_HashFinal / Keccak_HashSqueeze / Keccak_HashInstance | shared plumbing

#include "KeccakHash.h"
#include "SP800-185.h"
#include "SimpleFIPS202.h"

#include <cstdint>
#include <string>
#include <vector>

std::vector<unsigned char> xkcp_shake256_oneshot(const std::vector<unsigned char> &in, size_t outLen)
{
    std::vector<unsigned char> out(outLen);
    SHAKE256(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<unsigned char> xkcp_shake256_streaming(const std::vector<unsigned char> &in, size_t outLen)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHAKE256(&h);
    Keccak_HashUpdate(&h, in.data(), in.size() * 8);
    Keccak_HashFinal(&h, nullptr);
    std::vector<unsigned char> out(outLen);
    Keccak_HashSqueeze(&h, out.data(), out.size() * 8);
    return out;
}

std::vector<unsigned char> xkcp_shake256_raw_init(const std::vector<unsigned char> &in)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 1088, 512, 0, 0x1F);
    Keccak_HashUpdate(&h, in.data(), in.size() * 8);
    Keccak_HashFinal(&h, nullptr);
    std::vector<unsigned char> out(64);
    Keccak_HashSqueeze(&h, out.data(), out.size() * 8);
    return out;
}

std::vector<unsigned char> xkcp_cshake256_oneshot(const std::vector<unsigned char> &in, const std::string &custom)
{
    std::vector<unsigned char> out(64);
    cSHAKE256(in.data(), in.size() * 8, out.data(), out.size() * 8, nullptr, 0,
              reinterpret_cast<const BitSequence *>(custom.data()), custom.size() * 8);
    return out;
}

std::vector<unsigned char> xkcp_cshake256_streaming(const std::vector<unsigned char> &in, const std::string &custom)
{
    cSHAKE_Instance csk;
    cSHAKE256_Initialize(&csk, 0, nullptr, 0, reinterpret_cast<const BitSequence *>(custom.data()),
                         custom.size() * 8);
    cSHAKE256_Update(&csk, in.data(), in.size() * 8);
    cSHAKE256_Final(&csk, nullptr);
    std::vector<unsigned char> out(128);
    cSHAKE256_Squeeze(&csk, out.data(), out.size() * 8);
    return out;
}
