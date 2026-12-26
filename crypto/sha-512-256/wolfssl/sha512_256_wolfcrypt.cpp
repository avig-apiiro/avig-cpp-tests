// wolfSSL / wolfCrypt SHA-512/256 (wolfSSL master 5.9.6 headers). Enabled whenever SHA-512 is (configure
// --enable-sha512, the default); WOLFSSL_NOSHA512_256 turns it off (set by some tiny/QAT profiles and FIPS < v5.3).
// Native API (wolfssl/wolfcrypt/sha512.h, hash.h): wc_InitSha512_256[_ex], wc_Sha512_256Update, wc_Sha512_256Final,
// wc_Sha512_256FinalRaw, wc_Sha512_256Free, wc_Sha512_256GetHash, wc_Sha512_256Copy, wc_Sha512_256Transform, one-shot
// wc_Sha512_256Hash[_ex]; context typedef wc_Sha512_256 (= struct wc_Sha512, shared). Generic APIs take an int type:
// WC_SHA512_256 (= WC_HASH_TYPE_SHA512_256) for wc_HmacSetKey / wc_HKDF / wc_PBKDF2, WC_HASH_TYPE_SHA512_256 for
// wc_Hash / wc_HashInit. OpenSSL-compat layer (OPENSSL_EXTRA, wolfssl/openssl/*.h) maps SHA512_256_Init/Update/Final
// and EVP_sha512_256 to wolfSSL_* functions and defines the type SHA512_256_CTX (OpenSSL itself has none);
// EVP_get_digestbyname knows "SHA512-256" (WC_SN_sha512_256, XSTRCMP - case-sensitive).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_oneshot           | wc_Sha512_256Hash                              | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Stream::ctor       | wc_InitSha512_256_ex (wc_Sha512_256 member)    | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Stream::update     | wc_Sha512_256Update                            | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Stream::finish     | wc_Sha512_256Final                             | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Stream::~dtor      | wc_Sha512_256Free                              | CryptoFunction=digest (stretch; cleanup only)
//   SHA-512/256 | sha512_256_generic_hash      | WC_HASH_TYPE_SHA512_256 (arg 0 of wc_Hash)     | CryptoFunction=digest
//   SHA-512/256 | hmac_sha512_256              | WC_SHA512_256 (arg 1 of wc_HmacSetKey)         | CryptoFunction=mac
//   SHA-512/256 | hkdf_sha512_256              | WC_SHA512_256 (arg 0 of wc_HKDF)               | CryptoFunction unset (KDF)
//   SHA-512/256 | pbkdf2_sha512_256            | WC_SHA512_256 (arg 7 of wc_PBKDF2)             | CryptoFunction unset (KDF)
//   SHA-512/256 | compat_sha512_256            | SHA512_256_Init / _Update / _Final on SHA512_256_CTX (macros for wolfSSL_SHA512_256_*) | CryptoFunction=digest
//   SHA-512/256 | compat_evp_sha512_256        | EVP_sha512_256 (macro for wolfSSL_EVP_sha512_256) | CryptoFunction=digest
//   SHA-512/256 | compat_by_name               | EVP_get_digestbyname("SHA512-256")             | CryptoFunction=digest
// Expected NOT detected:
//   wc_Sha512 / wc_Sha512_256 type alone | the same struct for SHA-384 / SHA-512 / SHA-512/224 / SHA-512/256
//   WC_SHA512_256_DIGEST_SIZE           | size constant
//   wc_HmacUpdate / wc_HmacFinal         | generic plumbing; wc_HmacSetKey carries the type

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/pwdbased.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/openssl/evp.h>
#include <wolfssl/openssl/sha.h>

#include <string>
#include <vector>

std::vector<byte> sha512_256_oneshot(const std::string &data)
{
    std::vector<byte> out(WC_SHA512_256_DIGEST_SIZE);
    wc_Sha512_256Hash(reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()), out.data());
    return out;
}

class Sha512_256Stream {
public:
    Sha512_256Stream()
    {
        wc_InitSha512_256_ex(&sha_, nullptr, INVALID_DEVID);
    }

    ~Sha512_256Stream()
    {
        wc_Sha512_256Free(&sha_);
    }

    void update(const std::string &chunk)
    {
        wc_Sha512_256Update(&sha_, reinterpret_cast<const byte *>(chunk.data()), static_cast<word32>(chunk.size()));
    }

    std::vector<byte> finish()
    {
        std::vector<byte> out(WC_SHA512_256_DIGEST_SIZE);
        wc_Sha512_256Final(&sha_, out.data());
        return out;
    }

private:
    wc_Sha512_256 sha_{};
};

std::vector<byte> sha512_256_generic_hash(const std::string &data)
{
    std::vector<byte> out(WC_SHA512_256_DIGEST_SIZE);
    wc_Hash(WC_HASH_TYPE_SHA512_256, reinterpret_cast<const byte *>(data.data()), static_cast<word32>(data.size()),
            out.data(), static_cast<word32>(out.size()));
    return out;
}

std::vector<byte> hmac_sha512_256(const std::vector<byte> &key, const std::string &msg)
{
    Hmac hmac;
    wc_HmacInit(&hmac, nullptr, INVALID_DEVID);
    wc_HmacSetKey(&hmac, WC_SHA512_256, key.data(), static_cast<word32>(key.size()));
    wc_HmacUpdate(&hmac, reinterpret_cast<const byte *>(msg.data()), static_cast<word32>(msg.size()));
    std::vector<byte> out(WC_SHA512_256_DIGEST_SIZE);
    wc_HmacFinal(&hmac, out.data());
    wc_HmacFree(&hmac);
    return out;
}

std::vector<byte> hkdf_sha512_256(const std::vector<byte> &ikm, const std::vector<byte> &salt, const std::string &info)
{
    std::vector<byte> out(32);
    wc_HKDF(WC_SHA512_256, ikm.data(), static_cast<word32>(ikm.size()), salt.data(), static_cast<word32>(salt.size()),
            reinterpret_cast<const byte *>(info.data()), static_cast<word32>(info.size()), out.data(),
            static_cast<word32>(out.size()));
    return out;
}

std::vector<byte> pbkdf2_sha512_256(const std::string &password, const std::vector<byte> &salt)
{
    std::vector<byte> out(32);
    wc_PBKDF2(out.data(), reinterpret_cast<const byte *>(password.data()), static_cast<int>(password.size()),
              salt.data(), static_cast<int>(salt.size()), 600000, static_cast<int>(out.size()), WC_SHA512_256);
    return out;
}

std::vector<unsigned char> compat_sha512_256(const std::string &data)
{
    SHA512_256_CTX ctx;
    SHA512_256_Init(&ctx);
    SHA512_256_Update(&ctx, data.data(), data.size());
    std::vector<unsigned char> out(WC_SHA512_256_DIGEST_SIZE);
    SHA512_256_Final(out.data(), &ctx);
    return out;
}

const WOLFSSL_EVP_MD *compat_evp_sha512_256()
{
    return EVP_sha512_256();
}

const WOLFSSL_EVP_MD *compat_by_name()
{
    return EVP_get_digestbyname("SHA512-256");
}
