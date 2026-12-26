// wolfSSL false-positive traps for SHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | wolf_shake128          | wc_InitShake128 / wc_Shake128_Update / wc_Shake128_Final | (SHAKE128 label)
//   SHA3-256 | wolf_sha3_256          | wc_InitSha3_256 / wc_Sha3_256_Update / wc_Sha3_256_Final | (SHA3-256 label; same wc_Sha3
//            |                        |                                                          |  struct as wc_Shake)
// Expected NOT detected:
//   wc_InitKmac256 / wc_Kmac256_Update / wc_Kmac256_Final / wc_Kmac256Hash | KMAC256 (MAC on cSHAKE256), no LIM label
//   WC_SHA3_256_BLOCK_SIZE / WC_SHA3_256_DIGEST_SIZE                       | constants

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha3.h>

#include <string>
#include <vector>

std::vector<byte> wolf_shake128(const std::string &data)
{
    wc_Shake shake;
    std::vector<byte> out(32);
    wc_InitShake128(&shake, nullptr, INVALID_DEVID);
    wc_Shake128_Update(&shake, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()));
    wc_Shake128_Final(&shake, out.data(), static_cast<word32>(out.size()));
    wc_Shake128_Free(&shake);
    return out;
}

std::vector<byte> wolf_sha3_256(const std::string &data)
{
    wc_Sha3 sha3;
    std::vector<byte> out(WC_SHA3_256_DIGEST_SIZE);
    wc_InitSha3_256(&sha3, nullptr, INVALID_DEVID);
    wc_Sha3_256_Update(&sha3, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()));
    wc_Sha3_256_Final(&sha3, out.data());
    wc_Sha3_256_Free(&sha3);
    return out;
}

#ifdef WOLFSSL_KMAC256
std::vector<byte> wolf_kmac256(const std::vector<byte> &key, const std::string &data)
{
    wc_Kmac kmac;
    std::vector<byte> out(64);
    wc_InitKmac256(&kmac, key.data(), static_cast<word32>(key.size()), nullptr, 0, nullptr, INVALID_DEVID);
    wc_Kmac256_Update(&kmac, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()));
    wc_Kmac256_Final(&kmac, out.data(), static_cast<word32>(out.size()));
    wc_Kmac256_Free(&kmac);
    wc_Kmac256Hash(key.data(), static_cast<word32>(key.size()), nullptr, 0,
                   reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data(),
                   static_cast<word32>(out.size()));
    return out;
}
#endif
