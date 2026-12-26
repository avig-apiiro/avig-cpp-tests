// OpenSSL low-level SHA-256 API (openssl/sha.h). SHA256_Init / SHA256_Update / SHA256_Final / SHA256_Transform are
// OSSL_DEPRECATEDIN_3_0 but still very common; the one-shot SHA256() is NOT deprecated in 3.x. BoringSSL and LibreSSL
// keep all of them undeprecated (BoringSSL declares them in openssl/sha2.h, which openssl/sha.h includes).
// RSA_sign / RSA_verify take the digest as a NID (NID_sha256), also deprecated in 3.0.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_oneshot                  | SHA256(d, n, md)                            | CryptoFunction=digest
//   SHA-256 | sha256_incremental              | SHA256_Init / SHA256_Update / SHA256_Final  | CryptoFunction=digest
//   SHA-256 | Sha256Hasher (member + ctor)    | SHA256_Init on a SHA256_CTX member          | CryptoFunction=digest
//   SHA-256 | Sha256Hasher::update            | SHA256_Update                               | CryptoFunction=digest
//   SHA-256 | Sha256Hasher::finish            | SHA256_Final                                | CryptoFunction=digest
//   SHA-256 | sha256_heap_ctx                 | SHA256_Init on std::make_unique<SHA256_CTX>() | CryptoFunction=digest
//   SHA-256 | sha256_raw_block                | SHA256_Transform                            | CryptoFunction=digest
//   SHA-256 | rsa_sign_sha256_digest          | RSA_sign(NID_sha256, ...)                   | CryptoFunction=digest
// Expected NOT detected:
//   SHA256_CTX (type alone)             | also the context type of SHA224_Init/Update/Final - see not_sha256.cpp
//   SHA256_DIGEST_LENGTH                | size constant only
//   RSA_sign itself                     | RSA label (key type), the hash comes from the NID argument

#include <openssl/obj_mac.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include <array>
#include <memory>
#include <string>
#include <vector>

std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256_oneshot(const std::string &data)
{
    std::array<unsigned char, SHA256_DIGEST_LENGTH> md{};
    SHA256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), md.data());
    return md;
}

std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256_incremental(const std::vector<std::string> &chunks)
{
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    for (const auto &chunk : chunks) {
        SHA256_Update(&ctx, chunk.data(), chunk.size());
    }
    std::array<unsigned char, SHA256_DIGEST_LENGTH> md{};
    SHA256_Final(md.data(), &ctx);
    return md;
}

class Sha256Hasher
{
public:
    Sha256Hasher() { SHA256_Init(&ctx_); }

    void update(const void *data, size_t len) { SHA256_Update(&ctx_, data, len); }

    std::array<unsigned char, SHA256_DIGEST_LENGTH> finish()
    {
        std::array<unsigned char, SHA256_DIGEST_LENGTH> md{};
        SHA256_Final(md.data(), &ctx_);
        return md;
    }

private:
    SHA256_CTX ctx_{};
};

std::array<unsigned char, SHA256_DIGEST_LENGTH> sha256_heap_ctx(const std::string &data)
{
    auto ctx = std::make_unique<SHA256_CTX>();
    SHA256_Init(ctx.get());
    SHA256_Update(ctx.get(), data.data(), data.size());
    std::array<unsigned char, SHA256_DIGEST_LENGTH> md{};
    SHA256_Final(md.data(), ctx.get());
    return md;
}

void sha256_raw_block(SHA256_CTX *ctx, const unsigned char block[SHA256_CBLOCK])
{
    SHA256_Transform(ctx, block);
}

std::vector<unsigned char> rsa_sign_sha256_digest(RSA *rsa, const unsigned char digest[SHA256_DIGEST_LENGTH])
{
    std::vector<unsigned char> sig(RSA_size(rsa));
    unsigned int len = 0;
    RSA_sign(NID_sha256, digest, SHA256_DIGEST_LENGTH, sig.data(), &len, rsa);
    sig.resize(len);
    return sig;
}
