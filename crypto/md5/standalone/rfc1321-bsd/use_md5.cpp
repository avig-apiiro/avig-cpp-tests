// RFC 1321 reference API as vendored (`#include "md5.h"`) or from BSD libmd (`#include <md5.h>`). The context type
// MD5_CTX is shared with OpenSSL, but the functions are MD5Init/MD5Update/MD5Final (no underscore) - the RFC 1321
// names. Also: MD5End / MD5Data / MD5File one-shot hex helpers (BSD libmd only).
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_streaming                 | MD5Init / MD5Update / MD5Final                | CryptoFunction=digest
//   MD5 | md5_hex_end                   | MD5Init / MD5Update / MD5End                  | CryptoFunction=digest
//   MD5 | md5_hex_oneshot               | MD5Data                                       | CryptoFunction=digest
//   MD5 | md5_file_hex                  | MD5File                                       | CryptoFunction=digest
//   MD5 | Md5Stream (member + ctor)     | MD5_CTX member, MD5Init in ctor               | CryptoFunction=digest
// Expected NOT detected:
//   MD5_DIGEST_LENGTH / MD5_DIGEST_STRING_LENGTH | constants

#include "md5.h"

#include <array>
#include <string>

std::array<uint8_t, MD5_DIGEST_LENGTH> md5_streaming(const std::string &data)
{
    MD5_CTX ctx;
    MD5Init(&ctx);
    MD5Update(&ctx, reinterpret_cast<const uint8_t *>(data.data()), data.size());
    std::array<uint8_t, MD5_DIGEST_LENGTH> digest{};
    MD5Final(digest.data(), &ctx);
    return digest;
}

std::string md5_hex_end(const std::string &data)
{
    MD5_CTX ctx;
    MD5Init(&ctx);
    MD5Update(&ctx, reinterpret_cast<const uint8_t *>(data.data()), data.size());
    char hex[MD5_DIGEST_STRING_LENGTH];
    return MD5End(&ctx, hex);
}

std::string md5_hex_oneshot(const std::string &data)
{
    char hex[MD5_DIGEST_STRING_LENGTH];
    return MD5Data(reinterpret_cast<const uint8_t *>(data.data()), data.size(), hex);
}

std::string md5_file_hex(const std::string &path)
{
    char hex[MD5_DIGEST_STRING_LENGTH];
    const char *result = MD5File(path.c_str(), hex);
    if (result == nullptr) {
        return {};
    }
    return result;
}

class Md5Stream {
public:
    Md5Stream()
    {
        MD5Init(&ctx_);
    }

    void write(const std::string &chunk)
    {
        MD5Update(&ctx_, reinterpret_cast<const uint8_t *>(chunk.data()), chunk.size());
    }

private:
    MD5_CTX ctx_{};
};
