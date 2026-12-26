// XKCP (Keccak team reference/optimized code, CC0; also vendored as "KeccakHash.h" / "SimpleFIPS202.h" /
// "SP800-185.h", often under XKCP/ or libkeccak). Lengths in KeccakHash / SP800-185 are in BITS.
//   SimpleFIPS202: SHAKE128(out, outByteLen, in, inByteLen) - name decides.
//   KeccakHash:    macro Keccak_HashInitialize_SHAKE128(&h) = Keccak_HashInitialize(&h, 1344, 256, 0, 0x1F);
//                  Keccak_HashUpdate / Keccak_HashFinal / Keccak_HashSqueeze and Keccak_HashInstance are shared with
//                  SHAKE256 / SHA3-* - only the init decides. Raw init: rate 1344 + capacity 256 + suffix 0x1F.
//   SP800-185:     cSHAKE128 / cSHAKE128_Initialize (+ _Update / _Final / _Squeeze). Labeled SHAKE128 (Go precedent:
//                  NewCSHAKE128 / NewCShake128 are in Go.GoShake128CryptographyAlgorithm.json).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | xkcp_shake128_oneshot     | SHAKE128(out, outLen, in, inLen)                             |
//   SHAKE128 | xkcp_shake128_streaming   | Keccak_HashInitialize_SHAKE128                               |
//   SHAKE128 | xkcp_shake128_raw_init    | Keccak_HashInitialize(&h, 1344, 256, 0, 0x1F)                | args 1,2,4 decide
//   SHAKE128 | xkcp_cshake128_oneshot    | cSHAKE128                                                    | cSHAKE128
//   SHAKE128 | xkcp_cshake128_streaming  | cSHAKE128_Initialize (+ cSHAKE128_Update / _Squeeze)         | cSHAKE128
// Expected NOT detected:
//   Keccak_HashUpdate / Keccak_HashFinal / Keccak_HashSqueeze / Keccak_HashInstance | shared plumbing

#include "KeccakHash.h"
#include "SP800-185.h"
#include "SimpleFIPS202.h"

#include <cstdint>
#include <string>
#include <vector>

std::vector<unsigned char> xkcp_shake128_oneshot(const std::vector<unsigned char> &in, size_t outLen)
{
    std::vector<unsigned char> out(outLen);
    SHAKE128(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<unsigned char> xkcp_shake128_streaming(const std::vector<unsigned char> &in, size_t outLen)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHAKE128(&h);
    Keccak_HashUpdate(&h, in.data(), in.size() * 8);
    Keccak_HashFinal(&h, nullptr);
    std::vector<unsigned char> out(outLen);
    Keccak_HashSqueeze(&h, out.data(), out.size() * 8);
    return out;
}

std::vector<unsigned char> xkcp_shake128_raw_init(const std::vector<unsigned char> &in)
{
    Keccak_HashInstance h;
    Keccak_HashInitialize(&h, 1344, 256, 0, 0x1F);
    Keccak_HashUpdate(&h, in.data(), in.size() * 8);
    Keccak_HashFinal(&h, nullptr);
    std::vector<unsigned char> out(32);
    Keccak_HashSqueeze(&h, out.data(), out.size() * 8);
    return out;
}

std::vector<unsigned char> xkcp_cshake128_oneshot(const std::vector<unsigned char> &in, const std::string &custom)
{
    std::vector<unsigned char> out(32);
    cSHAKE128(in.data(), in.size() * 8, out.data(), out.size() * 8, nullptr, 0,
              reinterpret_cast<const BitSequence *>(custom.data()), custom.size() * 8);
    return out;
}

std::vector<unsigned char> xkcp_cshake128_streaming(const std::vector<unsigned char> &in, const std::string &custom)
{
    cSHAKE_Instance csk;
    cSHAKE128_Initialize(&csk, 0, nullptr, 0, reinterpret_cast<const BitSequence *>(custom.data()),
                         custom.size() * 8);
    cSHAKE128_Update(&csk, in.data(), in.size() * 8);
    cSHAKE128_Final(&csk, nullptr);
    std::vector<unsigned char> out(64);
    cSHAKE128_Squeeze(&csk, out.data(), out.size() * 8);
    return out;
}
