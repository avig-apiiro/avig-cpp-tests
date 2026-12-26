// BoringSSL (main, 2026-12) and AWS-LC: SHA3-384 is only the EVP getter EVP_sha3_384() declared in openssl/digest.h
// (reached through openssl/evp.h too). There is no EVP_MD_fetch / EVP_Q_* / EVP_MAC / EVP_KDF, and no low-level SHA3
// API. BoringSSL main has no NID_sha3_384 at all; AWS-LC has NID_sha3_384 = 967 (OpenSSL: 1098 - the numbers differ,
// match the macro name, never the value). HKDF lives in openssl/hkdf.h (HKDF / HKDF_extract / HKDF_expand, digest =
// arg 2).
// Neither has a Keccak-384 (AWS-LC's only Keccak getter is EVP_keccak256) and neither has a SHAKE of fixed size 384;
// the closest traps are EVP_sha384 (SHA-2) and SHAKE256 truncated to 48 bytes.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-384 | bssl_sha3_384_digest           | EVP_sha3_384                                  | CryptoFunction=digest
//   SHA3-384 | bssl_sha3_384_scoped_ctx       | EVP_sha3_384 (bssl::ScopedEVP_MD_CTX)         | CryptoFunction=digest
//   SHA3-384 | bssl_hmac_sha3_384             | EVP_sha3_384 (argument of HMAC)               | CryptoFunction=mac
//   SHA3-384 | bssl_hkdf_sha3_384             | EVP_sha3_384 (argument of HKDF)               | CryptoFunction unset (KDF)
//   SHA3-384 | bssl_hkdf_extract_sha3_384     | EVP_sha3_384 (argument of HKDF_extract)       | CryptoFunction unset (KDF)
// Expected NOT detected:
//   EVP_sha384 (bssl_sha2_384_digest)    | SHA-384 (SHA-2; label SHA-384)
//   EVP_shake256 (bssl_shake256_48)      | SHAKE256 XOF with a 48-byte output (label SHAKE256)

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>

#include <cstdint>
#include <string>
#include <vector>

std::vector<uint8_t> bssl_sha3_384_digest(const std::string &data)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha3_384(), nullptr);
    out.resize(len);
    return out;
}

std::vector<uint8_t> bssl_sha3_384_scoped_ctx(const std::vector<std::string> &chunks)
{
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_sha3_384(), nullptr);
    for (const auto &chunk : chunks) {
        EVP_DigestUpdate(ctx.get(), chunk.data(), chunk.size());
    }
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<uint8_t> bssl_hmac_sha3_384(const std::string &key, const std::string &msg)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha3_384(), key.data(), key.size(), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
         out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<uint8_t> bssl_hkdf_sha3_384(const std::vector<uint8_t> &ikm, const std::vector<uint8_t> &salt,
                                        const std::string &info)
{
    std::vector<uint8_t> out(48);
    HKDF(out.data(), out.size(), EVP_sha3_384(), ikm.data(), ikm.size(), salt.data(), salt.size(),
         reinterpret_cast<const uint8_t *>(info.data()), info.size());
    return out;
}

std::vector<uint8_t> bssl_hkdf_extract_sha3_384(const std::vector<uint8_t> &ikm, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> prk(EVP_MAX_MD_SIZE);
    size_t len = 0;
    HKDF_extract(prk.data(), &len, EVP_sha3_384(), ikm.data(), ikm.size(), salt.data(), salt.size());
    prk.resize(len);
    return prk;
}

// NOT SHA3-384: SHA-2 SHA-384 (label SHA-384).
std::vector<uint8_t> bssl_sha2_384_digest(const std::string &data)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha384(), nullptr);
    out.resize(len);
    return out;
}

// NOT SHA3-384: SHAKE256 XOF truncated to 48 bytes (label SHAKE256).
std::vector<uint8_t> bssl_shake256_48(const std::string &data)
{
    std::vector<uint8_t> out(48);
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}
