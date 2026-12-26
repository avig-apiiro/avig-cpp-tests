// BoringSSL / AWS-LC SHA-512/256. Unlike OpenSSL, both forks have a low-level SHA-512/256 API on the shared
// SHA512_CTX: SHA512_256_Init / SHA512_256_Update / SHA512_256_Final and the one-shot SHA512_256() (BoringSSL:
// `static inline` in openssl/sha2.h, which openssl/sha.h includes; AWS-LC: exported from openssl/sha.h). The context
// type SHA512_CTX is shared with SHA-384 / SHA-512 and must not decide the label. BoringSSL has no EVP_MD_fetch /
// EVP_Q_* / EVP_MAC / EVP_KDF; HKDF is in openssl/hkdf.h. EVP_get_digestbyname knows "SHA512-256" / "sha512-256" only
// (strcmp, case-sensitive; crypto/digest/digest_extra.cc). Build against BoringSSL or AWS-LC headers, not OpenSSL.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_lowlevel_oneshot   | SHA512_256                                   | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Hasher::ctor        | SHA512_256_Init (SHA512_CTX class member)    | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Hasher::update      | SHA512_256_Update                            | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Hasher::finish      | SHA512_256_Final                             | CryptoFunction=digest
//   SHA-512/256 | sha512_256_heap_ctx           | SHA512_256_Init / _Update / _Final on std::make_unique<SHA512_CTX>() | CryptoFunction=digest
//   SHA-512/256 | sha512_256_evp_scoped         | EVP_sha512_256 (with bssl::ScopedEVP_MD_CTX) | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_name            | EVP_get_digestbyname("SHA512-256")           | CryptoFunction=digest
//   SHA-512/256 | hkdf_sha512_256               | EVP_sha512_256 (argument of HKDF)            | CryptoFunction unset (KDF)
//   SHA-512/256 | hkdf_extract_expand_sha512_256 | EVP_sha512_256 (arguments of HKDF_extract / HKDF_expand) | CryptoFunction unset (KDF)
//   SHA-512/256 | hmac_sha512_256               | EVP_sha512_256 (argument of HMAC)            | CryptoFunction=mac
// Expected NOT detected:
//   SHA512_CTX                      | context type shared by SHA-384, SHA-512 and SHA-512/256
//   SHA512_256_DIGEST_LENGTH        | size constant
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <memory>
#include <string>
#include <vector>

std::vector<uint8_t> sha512_256_lowlevel_oneshot(const std::string &data)
{
    std::vector<uint8_t> out(SHA512_256_DIGEST_LENGTH);
    SHA512_256(reinterpret_cast<const uint8_t *>(data.data()), data.size(), out.data());
    return out;
}

class Sha512_256Hasher {
public:
    Sha512_256Hasher()
    {
        SHA512_256_Init(&ctx_);
    }

    void update(const std::string &chunk)
    {
        SHA512_256_Update(&ctx_, chunk.data(), chunk.size());
    }

    std::vector<uint8_t> finish()
    {
        std::vector<uint8_t> out(SHA512_256_DIGEST_LENGTH);
        SHA512_256_Final(out.data(), &ctx_);
        return out;
    }

private:
    SHA512_CTX ctx_{};
};

std::vector<uint8_t> sha512_256_heap_ctx(const std::vector<std::string> &chunks)
{
    auto ctx = std::make_unique<SHA512_CTX>();
    SHA512_256_Init(ctx.get());
    for (const auto &chunk : chunks) {
        SHA512_256_Update(ctx.get(), chunk.data(), chunk.size());
    }
    std::vector<uint8_t> out(SHA512_256_DIGEST_LENGTH);
    SHA512_256_Final(out.data(), ctx.get());
    return out;
}

std::vector<uint8_t> sha512_256_evp_scoped(const std::string &data)
{
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_sha512_256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}

const EVP_MD *sha512_256_by_name()
{
    return EVP_get_digestbyname("SHA512-256");
}

std::vector<uint8_t> hkdf_sha512_256(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt,
                                     const std::string &info)
{
    std::vector<uint8_t> out(32);
    HKDF(out.data(), out.size(), EVP_sha512_256(), secret.data(), secret.size(), salt.data(), salt.size(),
         reinterpret_cast<const uint8_t *>(info.data()), info.size());
    return out;
}

std::vector<uint8_t> hkdf_extract_expand_sha512_256(const std::vector<uint8_t> &secret, const std::string &info)
{
    uint8_t prk[EVP_MAX_MD_SIZE];
    size_t prk_len = 0;
    HKDF_extract(prk, &prk_len, EVP_sha512_256(), secret.data(), secret.size(), nullptr, 0);
    std::vector<uint8_t> out(64);
    HKDF_expand(out.data(), out.size(), EVP_sha512_256(), prk, prk_len,
                reinterpret_cast<const uint8_t *>(info.data()), info.size());
    return out;
}

std::vector<uint8_t> hmac_sha512_256(const std::string &key, const std::string &msg)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha512_256(), key.data(), key.size(), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
         out.data(), &len);
    out.resize(len);
    return out;
}
