// False-positive traps for wolfSSL SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   wc_InitSha512 / wc_Sha512Update / wc_Sha512Final / wc_Sha512Hash | plain SHA-512
//   wc_InitSha512_224 / wc_Sha512_224Hash / WC_SHA512_224            | SHA-512/224
//   wc_Sha256Hash / WC_SHA256                                         | SHA-256 (same output size)
//   wc_Sha3_256Hash / WC_SHA3_256                                     | SHA3-256
//   wc_HashGetDigestSize(WC_HASH_TYPE_SHA512_256)                     | size query, no hashing
//   WC_SHA512_256_DIGEST_SIZE                                         | constant

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/sha512.h>

#include <string>
#include <vector>

std::vector<byte> sha512_streaming(const std::string &data)
{
    wc_Sha512 sha;
    wc_InitSha512(&sha);
    wc_Sha512Update(&sha, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()));
    std::vector<byte> out(WC_SHA512_DIGEST_SIZE);
    wc_Sha512Final(&sha, out.data());
    wc_Sha512Free(&sha);
    return out;
}

std::vector<byte> sha512_224_oneshot(const std::string &data)
{
    std::vector<byte> out(WC_SHA512_224_DIGEST_SIZE);
    wc_Sha512_224Hash(reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data());
    return out;
}

std::vector<byte> sha256_oneshot(const std::string &data)
{
    std::vector<byte> out(WC_SHA256_DIGEST_SIZE);
    wc_Sha256Hash(reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data());
    return out;
}

std::vector<byte> sha3_256_oneshot(const std::string &data)
{
    std::vector<byte> out(WC_SHA3_256_DIGEST_SIZE);
    wc_Sha3_256Hash(reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data());
    return out;
}

int hmac_sha512_224(Hmac *hmac, const std::vector<byte> &key)
{
    return wc_HmacSetKey(hmac, WC_SHA512_224, key.data(), static_cast<word32>(key.size()));
}

int sha512_256_size()
{
    return wc_HashGetDigestSize(WC_HASH_TYPE_SHA512_256) + WC_SHA512_256_DIGEST_SIZE;
}
