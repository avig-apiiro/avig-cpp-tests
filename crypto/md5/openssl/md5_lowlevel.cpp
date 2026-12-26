// OpenSSL low-level MD5 API (openssl/md5.h). All functions are OSSL_DEPRECATEDIN_3_0 but still shipped and still very
// common (MD5_Init is the single most frequent MD5 symbol in C++ on GitHub). Compiled out under OPENSSL_NO_MD5.
// The same names (MD5_CTX / MD5_Init / MD5_Update / MD5_Final) are also used by the Solar Designer public-domain md5.h,
// by Apple's CommonCrypto (#define MD5_Init CC_MD5_Init under COMMON_DIGEST_FOR_OPENSSL), and by wolfSSL's OpenSSL
// compat layer - so a name-only rule also covers those.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_oneshot                   | MD5(data, len, out)                         | CryptoFunction=digest
//   MD5 | md5_streaming                 | MD5_Init / MD5_Update / MD5_Final           | CryptoFunction=digest
//   MD5 | Md5Hasher (class member)      | MD5_CTX member + MD5_Init in ctor           | CryptoFunction=digest
//   MD5 | md5_heap_context              | std::make_unique<MD5_CTX>() + MD5_Init      | CryptoFunction=digest
//   MD5 | md5_compress_block            | MD5_Transform                               | CryptoFunction=digest
// Expected NOT detected:
//   MD5_DIGEST_LENGTH                   | buffer-size constant; appears next to real uses, not a use on its own
//   MD5_CBLOCK / MD5_LONG               | constants/typedefs

#include <openssl/md5.h>

#include <array>
#include <cstdio>
#include <memory>
#include <string>

std::array<unsigned char, MD5_DIGEST_LENGTH> md5_oneshot(const std::string &data)
{
    std::array<unsigned char, MD5_DIGEST_LENGTH> out{};
    MD5(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

std::array<unsigned char, MD5_DIGEST_LENGTH> md5_streaming(std::FILE *file)
{
    MD5_CTX ctx;
    MD5_Init(&ctx);
    unsigned char buffer[4096];
    size_t n = 0;
    while ((n = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
        MD5_Update(&ctx, buffer, n);
    }
    std::array<unsigned char, MD5_DIGEST_LENGTH> out{};
    MD5_Final(out.data(), &ctx);
    return out;
}

class Md5Hasher {
public:
    Md5Hasher()
    {
        MD5_Init(&ctx_);
    }

    void add(const std::string &chunk)
    {
        MD5_Update(&ctx_, chunk.data(), chunk.size());
    }

    std::string hex()
    {
        unsigned char digest[MD5_DIGEST_LENGTH];
        MD5_Final(digest, &ctx_);
        char text[2 * MD5_DIGEST_LENGTH + 1];
        for (int i = 0; i < MD5_DIGEST_LENGTH; ++i) {
            std::snprintf(text + 2 * i, 3, "%02x", digest[i]);
        }
        return std::string(text, 2 * MD5_DIGEST_LENGTH);
    }

private:
    MD5_CTX ctx_{};
};

std::unique_ptr<MD5_CTX> md5_heap_context()
{
    auto ctx = std::make_unique<MD5_CTX>();
    MD5_Init(ctx.get());
    return ctx;
}

void md5_compress_block(MD5_CTX *ctx, const unsigned char block[MD5_CBLOCK])
{
    MD5_Transform(ctx, block);
}
