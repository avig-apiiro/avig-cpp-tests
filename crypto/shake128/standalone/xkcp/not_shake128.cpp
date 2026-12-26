// XKCP false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | xkcp_shake256          | SHAKE256(...) / Keccak_HashInitialize_SHAKE256       | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | xkcp_sha3_256          | SHA3_256(...)                                        | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   KMAC128 / KMAC128_Initialize          | KMAC128 is a MAC built on cSHAKE128; no LIM label
//   TurboSHAKE128_Initialize / TurboSHAKE(256, ...) | TurboSHAKE128 (12-round Keccak-p, RFC 9861) - different XOF
//   KT128 / KangarooTwelve(128, ...)      | KangarooTwelve (RFC 9861) - different XOF, built on TurboSHAKE128
//   Keccak_HashInitialize(&h, 1344, 256, 0, 0x01) | raw Keccak with the pre-FIPS 0x01 suffix: not SHAKE128 (suffix 0x1F)
//   Keccak_HashInitialize(&h, 1088, 512, 0, 0x1F) | SHAKE256 parameters (rate 1088), not SHAKE128

#include "KangarooTwelve.h"
#include "KeccakHash.h"
#include "SP800-185.h"
#include "SimpleFIPS202.h"
#include "TurboSHAKE.h"

#include <vector>

std::vector<unsigned char> xkcp_shake256(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(64);
    SHAKE256(out.data(), out.size(), in.data(), in.size());
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHAKE256(&h);
    return out;
}

std::vector<unsigned char> xkcp_sha3_256(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    SHA3_256(out.data(), in.data(), in.size());
    return out;
}

std::vector<unsigned char> xkcp_kmac128(const std::vector<unsigned char> &key, const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    KMAC128(key.data(), key.size() * 8, in.data(), in.size() * 8, out.data(), out.size() * 8, nullptr, 0);
    KMAC_Instance kmac;
    KMAC128_Initialize(&kmac, key.data(), key.size() * 8, 256, nullptr, 0);
    return out;
}

std::vector<unsigned char> xkcp_turboshake128(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    TurboSHAKE(256, in.data(), in.size(), 0x1F, out.data(), out.size());
    TurboSHAKE_Instance ts;
    TurboSHAKE128_Initialize(&ts);
    return out;
}

std::vector<unsigned char> xkcp_kangarootwelve(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    KT128(in.data(), in.size(), out.data(), out.size(), nullptr, 0);
    KangarooTwelve(128, in.data(), in.size(), out.data(), out.size(), nullptr, 0);
    return out;
}

void xkcp_raw_non_shake128()
{
    Keccak_HashInstance keccak;
    Keccak_HashInitialize(&keccak, 1344, 256, 0, 0x01);
    Keccak_HashInstance shake256;
    Keccak_HashInitialize(&shake256, 1088, 512, 0, 0x1F);
}
