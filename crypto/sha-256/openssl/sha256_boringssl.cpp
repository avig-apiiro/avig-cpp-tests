// BoringSSL (also AWS-LC) deltas. No EVP_MD_fetch / EVP_Q_* / EVP_MAC / EVP_KDF. EVP_sha256() is declared in
// openssl/digest.h (reached through openssl/evp.h). SHA256_* live in openssl/sha2.h (openssl/sha.h includes it) and are
// not deprecated; SHA256() is a static inline in C++. HKDF has its own one-call API in openssl/hkdf.h (OpenSSL has no
// such header). HPKE KDF/KEM getters name HKDF-SHA256 in the function name.
// Compile-check against BoringSSL include/ only (not OpenSSL).
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | boring_sha256_oneshot         | SHA256(d, n, md)                            | CryptoFunction=digest
//   SHA-256 | boring_sha256_scoped_ctx      | EVP_sha256 (argument of EVP_DigestInit_ex on bssl::ScopedEVP_MD_CTX) | CryptoFunction=digest
//   SHA-256 | boring_sha256_blocks          | SHA256_TransformBlocks                      | CryptoFunction=digest
//   SHA-256 | boring_hkdf_sha256            | EVP_sha256 (argument of HKDF)               | CryptoFunction unset (KDF)
//   SHA-256 | boring_hkdf_extract_sha256    | EVP_sha256 (argument of HKDF_extract)       | CryptoFunction unset (KDF)
//   SHA-256 | boring_hpke_setup             | EVP_hpke_hkdf_sha256 (optional; HPKE suite getter naming HKDF-SHA256) | CryptoFunction unset (KDF)
// Expected NOT detected:
//   EVP_hpke_x25519_hkdf_sha256         | HPKE KEM getter; owned by an X25519/HPKE label (optional SHA-256)
//   EVP_hpke_aes_128_gcm                | AES
//   HKDF itself                         | KDF plumbing; the EVP_MD argument decides

#include <openssl/digest.h>
#include <openssl/hkdf.h>
#include <openssl/hpke.h>
#include <openssl/sha.h>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

std::array<uint8_t, SHA256_DIGEST_LENGTH> boring_sha256_oneshot(const std::string &data)
{
    std::array<uint8_t, SHA256_DIGEST_LENGTH> md{};
    SHA256(reinterpret_cast<const uint8_t *>(data.data()), data.size(), md.data());
    return md;
}

std::vector<uint8_t> boring_sha256_scoped_ctx(const std::string &data)
{
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    std::vector<uint8_t> md(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), md.data(), &len);
    md.resize(len);
    return md;
}

void boring_sha256_blocks(uint32_t state[8], const uint8_t *data, size_t blocks)
{
    SHA256_TransformBlocks(state, data, blocks);
}

std::vector<uint8_t> boring_hkdf_sha256(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt,
                                        const std::string &info)
{
    std::vector<uint8_t> out(32);
    HKDF(out.data(), out.size(), EVP_sha256(), secret.data(), secret.size(), salt.data(), salt.size(),
         reinterpret_cast<const uint8_t *>(info.data()), info.size());
    return out;
}

std::vector<uint8_t> boring_hkdf_extract_sha256(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> prk(EVP_MAX_MD_SIZE);
    size_t len = 0;
    HKDF_extract(prk.data(), &len, EVP_sha256(), secret.data(), secret.size(), salt.data(), salt.size());
    prk.resize(len);
    return prk;
}

bool boring_hpke_setup(EVP_HPKE_CTX *ctx, uint8_t *enc, size_t *enc_len, size_t max_enc, const uint8_t *peer_key,
                       size_t peer_key_len)
{
    return EVP_HPKE_CTX_setup_sender(ctx, enc, enc_len, max_enc, EVP_hpke_x25519_hkdf_sha256(), EVP_hpke_hkdf_sha256(),
                                     EVP_hpke_aes_128_gcm(), peer_key, peer_key_len, nullptr, 0) == 1;
}
