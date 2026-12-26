// wolfSSL false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | wolf_shake256     | wc_InitShake256, wc_Shake256_Update, wc_Shake256_Final  | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | wolf_sha3_256     | wc_InitSha3_256                                         | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   wc_InitKmac128 / wc_Kmac128Hash (KMAC128, built on cSHAKE128; wolfSSL 5.9.4+) | MAC, no LIM label
//   WC_SHA3_128_BLOCK_SIZE / wc_HashGetDigestSize(WC_HASH_TYPE_SHAKE128) | size constant / query

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha3.h>

#include <vector>

std::vector<byte> wolf_shake256(const std::vector<byte> &in)
{
    wc_Shake shake;
    wc_InitShake256(&shake, nullptr, INVALID_DEVID);
    wc_Shake256_Update(&shake, in.data(), static_cast<word32>(in.size()));
    std::vector<byte> out(64);
    wc_Shake256_Final(&shake, out.data(), static_cast<word32>(out.size()));
    return out;
}

std::vector<byte> wolf_sha3_256(const std::vector<byte> &in)
{
    wc_Sha3 sha;
    wc_InitSha3_256(&sha, nullptr, INVALID_DEVID);
    wc_Sha3_256_Update(&sha, in.data(), static_cast<word32>(in.size()));
    std::vector<byte> out(WC_SHA3_256_DIGEST_SIZE);
    wc_Sha3_256_Final(&sha, out.data());
    return out;
}

std::vector<byte> wolf_kmac128(const std::vector<byte> &key, const std::vector<byte> &in)
{
    std::vector<byte> out(32);
    wc_Kmac128Hash(key.data(), static_cast<word32>(key.size()), nullptr, 0, in.data(), static_cast<word32>(in.size()),
                   out.data(), static_cast<word32>(out.size()));
    wc_Kmac kmac;
    wc_InitKmac128(&kmac, key.data(), static_cast<word32>(key.size()), nullptr, 0, nullptr, INVALID_DEVID);
    return out;
}

int shake128_sizes()
{
    return WC_SHA3_128_BLOCK_SIZE + wc_HashGetDigestSize(WC_HASH_TYPE_SHAKE128);
}
