// wolfSSL / wolfCrypt (checked against master 0829c74 headers; cSHAKE/KMAC also in release v5.9.6-stable).
// Build flags: WOLFSSL_SHA3 + WOLFSSL_SHAKE256 (configure --enable-shake256). Headers: wolfssl/wolfcrypt/sha3.h,
// wolfssl/wolfcrypt/hash.h; OpenSSL-compat layer wolfssl/openssl/evp.h.
//   Native:  wc_InitShake256 / wc_Shake256_Update / wc_Shake256_Final(shake, out, outLen) /
//            wc_Shake256_Absorb + wc_Shake256_SqueezeBlocks / wc_Shake256_Free / _Reset / _Copy on wc_Shake
//            (typedef of wc_Sha3); one-shot wc_Shake256Hash / wc_Shake256Hash_ex (hash.h).
//   Generic: hash type WC_HASH_TYPE_SHAKE256 (enum wc_HashType; value differs by build: 19 or 21 - match the name),
//            WC_SHAKE256 (= WC_HASH_TYPE_SHAKE256) and the old-name macro `#define SHAKE256 WC_SHAKE256`
//            (collides with Crypto++ SHAKE256 / XKCP SHAKE256(...) - all mean SHAKE256).
//   cSHAKE256 (WOLFSSL_CSHAKE256, auto-enabled by WOLFSSL_KMAC/WOLFSSL_CSHAKE + SHAKE256): wc_InitCshake256 /
//            wc_Cshake256_Update / _Final / _Free on wc_Cshake, one-shot wc_Cshake256. Labeled SHAKE256 (Go precedent).
//   Compat:  EVP_shake256 (= wolfSSL_EVP_shake256), NID_shake256 (WC_NID_shake256 = 1101) - same rules as OpenSSL.
// Output length = the outLen / hashLen argument.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | wolf_shake256_streaming  | wc_InitShake256, wc_Shake256_Update, wc_Shake256_Final        |
//   SHAKE256 | wolf_shake256_squeeze    | wc_Shake256_Absorb, wc_Shake256_SqueezeBlocks                 |
//   SHAKE256 | wolf_shake256_oneshot    | wc_Shake256Hash                                              | output 64 bytes
//   SHAKE256 | wolf_shake256_generic    | WC_HASH_TYPE_SHAKE256 (arg 0 of wc_Hash)                     |
//   SHAKE256 | wolf_cshake256_streaming | wc_InitCshake256 (+ wc_Cshake256_Update / _Final)            | cSHAKE256
//   SHAKE256 | wolf_cshake256_oneshot   | wc_Cshake256                                                 | cSHAKE256
//   SHAKE256 | wolf_compat_evp          | EVP_shake256 (wolfSSL OpenSSL-compat)                        |
// Expected NOT detected:
//   wc_Shake / wc_Cshake / wc_Shake256_Free (types, cleanup)  | optional; the init/update/final calls already report
//   WC_SHA3_256_BLOCK_SIZE                                    | constant

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/openssl/evp.h>

#include <string>
#include <vector>

std::vector<byte> wolf_shake256_streaming(const std::string &data, word32 outLen)
{
    wc_Shake shake;
    std::vector<byte> out(outLen);
    wc_InitShake256(&shake, nullptr, INVALID_DEVID);
    wc_Shake256_Update(&shake, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()));
    wc_Shake256_Final(&shake, out.data(), outLen);
    wc_Shake256_Free(&shake);
    return out;
}

std::vector<byte> wolf_shake256_squeeze(const std::vector<byte> &seed, word32 blocks)
{
    wc_Shake shake;
    std::vector<byte> out(blocks * WC_SHA3_256_BLOCK_SIZE);
    wc_InitShake256(&shake, nullptr, INVALID_DEVID);
    wc_Shake256_Absorb(&shake, seed.data(), static_cast<word32>(seed.size()));
    wc_Shake256_SqueezeBlocks(&shake, out.data(), blocks);
    wc_Shake256_Free(&shake);
    return out;
}

std::vector<byte> wolf_shake256_oneshot(const std::string &data)
{
    std::vector<byte> out(64);
    wc_Shake256Hash(reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data(),
                    static_cast<word32>(out.size()));
    return out;
}

std::vector<byte> wolf_shake256_generic(const std::string &data)
{
    std::vector<byte> out(64);
    wc_Hash(WC_HASH_TYPE_SHAKE256, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()),
            out.data(), static_cast<word32>(out.size()));
    return out;
}

#ifdef WOLFSSL_CSHAKE256
std::vector<byte> wolf_cshake256_streaming(const std::string &data, const std::string &custom)
{
    wc_Cshake cshake;
    std::vector<byte> out(64);
    wc_InitCshake256(&cshake, nullptr, 0, reinterpret_cast<const byte *>(custom.data()),
                     static_cast<word32>(custom.size()), nullptr, INVALID_DEVID);
    wc_Cshake256_Update(&cshake, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()));
    wc_Cshake256_Final(&cshake, out.data(), static_cast<word32>(out.size()));
    wc_Cshake256_Free(&cshake);
    return out;
}

std::vector<byte> wolf_cshake256_oneshot(const std::string &data, const std::string &custom)
{
    std::vector<byte> out(64);
    wc_Cshake256(nullptr, 0, reinterpret_cast<const byte *>(custom.data()), static_cast<word32>(custom.size()),
                 reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data(),
                 static_cast<word32>(out.size()));
    return out;
}
#endif

std::vector<unsigned char> wolf_compat_evp(const std::string &data)
{
    std::vector<unsigned char> out(64);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}
