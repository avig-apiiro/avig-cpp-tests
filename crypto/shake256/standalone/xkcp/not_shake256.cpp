// XKCP false-positive traps for SHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | xkcp_shake128          | SHAKE128(...) / Keccak_HashInitialize_SHAKE128       | (SHAKE128 label, not SHAKE256)
//   SHA3-256 | xkcp_sha3_256          | SHA3_256(...) / Keccak_HashInitialize_SHA3_256       | (SHA3-256 label, same rate 1088)
//   SHA3-256 | xkcp_raw_non_shake256 (sha3) | Keccak_HashInitialize(&h, 1088, 512, 256, 0x06) | (SHA3-256 label, not SHAKE256)
//   SHAKE128 | xkcp_raw_non_shake256 (shake128) | Keccak_HashInitialize(&h, 1344, 256, 0, 0x1F) | (SHAKE128 label, not SHAKE256)
// Expected NOT detected:
//   KMAC256 / KMAC256_Initialize          | KMAC256 is a MAC built on cSHAKE256; no LIM label
//   TurboSHAKE256_Initialize / TurboSHAKE(512, ...) | TurboSHAKE256 (12-round Keccak-p, RFC 9861) - different XOF
//   KangarooTwelve(256, ...)              | KT256 (RFC 9861) - different XOF, built on TurboSHAKE256
//   Keccak_HashInitialize(&h, 1088, 512, 0, 0x01) | raw Keccak with the pre-FIPS 0x01 suffix: not SHAKE256 (suffix 0x1F)

#include "KangarooTwelve.h"
#include "KeccakHash.h"
#include "SP800-185.h"
#include "SimpleFIPS202.h"
#include "TurboSHAKE.h"

#include <vector>

std::vector<unsigned char> xkcp_shake128(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    SHAKE128(out.data(), out.size(), in.data(), in.size());
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHAKE128(&h);
    return out;
}

std::vector<unsigned char> xkcp_sha3_256(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    SHA3_256(out.data(), in.data(), in.size());
    Keccak_HashInstance h;
    Keccak_HashInitialize_SHA3_256(&h);
    return out;
}

std::vector<unsigned char> xkcp_kmac256(const std::vector<unsigned char> &key, const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(64);
    KMAC256(key.data(), key.size() * 8, in.data(), in.size() * 8, out.data(), out.size() * 8, nullptr, 0);
    KMAC_Instance kmac;
    KMAC256_Initialize(&kmac, key.data(), key.size() * 8, 512, nullptr, 0);
    return out;
}

std::vector<unsigned char> xkcp_turboshake256(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(64);
    TurboSHAKE(512, in.data(), in.size(), 0x1F, out.data(), out.size());
    TurboSHAKE_Instance ts;
    TurboSHAKE256_Initialize(&ts);
    return out;
}

std::vector<unsigned char> xkcp_kangarootwelve_256(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(64);
    KangarooTwelve(256, in.data(), in.size(), out.data(), out.size(), nullptr, 0);
    return out;
}

void xkcp_raw_non_shake256()
{
    Keccak_HashInstance keccak;
    Keccak_HashInitialize(&keccak, 1088, 512, 0, 0x01);
    Keccak_HashInstance sha3;
    Keccak_HashInitialize(&sha3, 1088, 512, 256, 0x06);
    Keccak_HashInstance shake128;
    Keccak_HashInitialize(&shake128, 1344, 256, 0, 0x1F);
}
