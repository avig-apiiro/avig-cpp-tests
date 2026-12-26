// wolfSSL / wolfCrypt (checked against master 0829c74 headers; SHAKE128 needs --enable-shake128 / WOLFSSL_SHAKE128,
// cSHAKE128 needs WOLFSSL_CSHAKE or WOLFSSL_KMAC and v5.9.4+). SHAKE128 is named by the function names:
//   wc_InitShake128, wc_Shake128_Update, wc_Shake128_Final, wc_Shake128_Absorb, wc_Shake128_SqueezeBlocks,
//   wc_Shake128_Free / _Reset / _Copy on wc_Shake (= wc_Sha3); one-shot wc_Shake128Hash[_ex] (wolfcrypt/hash.h);
//   hash type WC_HASH_TYPE_SHAKE128 (wc_Hash / wc_HashInit arg 0), WC_SHAKE128 and the old-name macro
//   `#define SHAKE128 WC_SHAKE128` (same spelling as Crypto++'s class and XKCP's function - all mean SHAKE128);
//   cSHAKE128: wc_InitCshake128 / wc_Cshake128_Update / _Final, one-shot wc_Cshake128 (labeled SHAKE128);
//   OpenSSL compat: EVP_shake128 (= wolfSSL_EVP_shake128), NID_shake128, SN_shake128 "SHAKE128".
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | wolf_shake128_streaming  | wc_InitShake128, wc_Shake128_Update, wc_Shake128_Final  |
//   SHAKE128 | wolf_shake128_blocks     | wc_Shake128_Absorb, wc_Shake128_SqueezeBlocks           |
//   SHAKE128 | wolf_shake128_oneshot    | wc_Shake128Hash                                         |
//   SHAKE128 | wolf_shake128_generic    | WC_HASH_TYPE_SHAKE128 (arg 0 of wc_Hash)                |
//   SHAKE128 | wolf_cshake128           | wc_InitCshake128 (+ wc_Cshake128_Update / _Final)       | cSHAKE128
//   SHAKE128 | wolf_cshake128_oneshot   | wc_Cshake128                                            | cSHAKE128
//   SHAKE128 | wolf_compat_evp          | EVP_shake128 (compat layer)                             |
// Expected NOT detected:
//   wc_Shake / wc_Sha3 (types), wc_Shake128_Free  | types / cleanup
//   EVP_DigestFinalXOF                             | generic XOF plumbing

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/openssl/evp.h>

#include <string>
#include <vector>

std::vector<byte> wolf_shake128_streaming(const std::vector<byte> &in, word32 outLen)
{
    wc_Shake shake;
    wc_InitShake128(&shake, nullptr, INVALID_DEVID);
    wc_Shake128_Update(&shake, in.data(), static_cast<word32>(in.size()));
    std::vector<byte> out(outLen);
    wc_Shake128_Final(&shake, out.data(), outLen);
    wc_Shake128_Free(&shake);
    return out;
}

std::vector<byte> wolf_shake128_blocks(wc_Shake *shake, const std::vector<byte> &seed, word32 blocks)
{
    wc_Shake128_Absorb(shake, seed.data(), static_cast<word32>(seed.size()));
    std::vector<byte> out(blocks * WC_SHA3_128_BLOCK_SIZE);
    wc_Shake128_SqueezeBlocks(shake, out.data(), blocks);
    return out;
}

std::vector<byte> wolf_shake128_oneshot(const std::vector<byte> &in)
{
    std::vector<byte> out(32);
    wc_Shake128Hash(in.data(), static_cast<word32>(in.size()), out.data(), static_cast<word32>(out.size()));
    return out;
}

std::vector<byte> wolf_shake128_generic(const std::vector<byte> &in)
{
    std::vector<byte> out(32);
    wc_Hash(WC_HASH_TYPE_SHAKE128, in.data(), static_cast<word32>(in.size()), out.data(),
            static_cast<word32>(out.size()));
    return out;
}

std::vector<byte> wolf_cshake128(const std::vector<byte> &in, const std::string &custom)
{
    wc_Cshake cshake;
    wc_InitCshake128(&cshake, nullptr, 0, reinterpret_cast<const byte *>(custom.data()),
                     static_cast<word32>(custom.size()), nullptr, INVALID_DEVID);
    wc_Cshake128_Update(&cshake, in.data(), static_cast<word32>(in.size()));
    std::vector<byte> out(32);
    wc_Cshake128_Final(&cshake, out.data(), static_cast<word32>(out.size()));
    wc_Cshake128_Free(&cshake);
    return out;
}

std::vector<byte> wolf_cshake128_oneshot(const std::vector<byte> &in, const std::string &custom)
{
    std::vector<byte> out(32);
    wc_Cshake128(nullptr, 0, reinterpret_cast<const byte *>(custom.data()), static_cast<word32>(custom.size()),
                 in.data(), static_cast<word32>(in.size()), out.data(), static_cast<word32>(out.size()));
    return out;
}

std::vector<unsigned char> wolf_compat_evp(const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake128(), nullptr);
    EVP_DigestUpdate(ctx, in.data(), in.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}
