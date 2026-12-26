// BoringSSL (main, 2026-12) and AWS-LC: SHA3-512 is only the EVP getter EVP_sha3_512() declared in openssl/digest.h
// (reached through openssl/evp.h too). There is no EVP_MD_fetch / EVP_Q_* / EVP_MAC / EVP_KDF, and no low-level SHA3
// API. BoringSSL main has no NID_sha3_512 at all; AWS-LC has NID_sha3_512 = 968 (OpenSSL: 1099 - the numbers differ,
// match the macro name, never the value). HKDF lives in openssl/hkdf.h (HKDF / HKDF_extract / HKDF_expand, digest =
// arg 2).
// AWS-LC also has EVP_keccak256() - Ethereum Keccak-256 with the pre-FIPS 0x01 padding; there is no EVP_keccak512.
// A Keccak negative, never SHA3-512.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | bssl_sha3_512_digest           | EVP_sha3_512                                  | CryptoFunction=digest
//   SHA3-512 | bssl_sha3_512_scoped_ctx       | EVP_sha3_512 (bssl::ScopedEVP_MD_CTX)         | CryptoFunction=digest
//   SHA3-512 | bssl_hmac_sha3_512             | EVP_sha3_512 (argument of HMAC)               | CryptoFunction=mac
//   SHA3-512 | bssl_hkdf_sha3_512             | EVP_sha3_512 (argument of HKDF)               | CryptoFunction unset (KDF)
//   SHA3-512 | bssl_hkdf_extract_sha3_512     | EVP_sha3_512 (argument of HKDF_extract)       | CryptoFunction unset (KDF)
// Expected NOT detected:
//   EVP_keccak256 (AWS-LC only)    | Keccak-256 (Ethereum padding), not SHA3-512
//   EVP_shake256 (64-byte output)  | SHAKE256 XOF, different label even at 512 bits of output

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/hmac.h>

#include <cstdint>
#include <string>
#include <vector>

std::vector<uint8_t> bssl_sha3_512_digest(const std::string &data)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha3_512(), nullptr);
    out.resize(len);
    return out;
}

std::vector<uint8_t> bssl_sha3_512_scoped_ctx(const std::vector<std::string> &chunks)
{
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_sha3_512(), nullptr);
    for (const auto &chunk : chunks) {
        EVP_DigestUpdate(ctx.get(), chunk.data(), chunk.size());
    }
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<uint8_t> bssl_hmac_sha3_512(const std::string &key, const std::string &msg)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha3_512(), key.data(), key.size(), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
         out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<uint8_t> bssl_hkdf_sha3_512(const std::vector<uint8_t> &ikm, const std::vector<uint8_t> &salt,
                                        const std::string &info)
{
    std::vector<uint8_t> out(64);
    HKDF(out.data(), out.size(), EVP_sha3_512(), ikm.data(), ikm.size(), salt.data(), salt.size(),
         reinterpret_cast<const uint8_t *>(info.data()), info.size());
    return out;
}

std::vector<uint8_t> bssl_hkdf_extract_sha3_512(const std::vector<uint8_t> &ikm, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> prk(EVP_MAX_MD_SIZE);
    size_t len = 0;
    HKDF_extract(prk.data(), &len, EVP_sha3_512(), ikm.data(), ikm.size(), salt.data(), salt.size());
    prk.resize(len);
    return prk;
}

#if defined(OPENSSL_IS_AWSLC)
// NOT SHA3-512: AWS-LC's Ethereum Keccak-256 (padding byte 0x01). AWS-LC has no Keccak-512 getter.
std::vector<uint8_t> awslc_ethereum_keccak256(const std::string &data)
{
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_keccak256(), nullptr);
    out.resize(len);
    return out;
}
#endif

// NOT SHA3-512: SHAKE256 XOF (label SHAKE256).
std::vector<uint8_t> bssl_shake256_64(const std::string &data)
{
    std::vector<uint8_t> out(64);
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}
