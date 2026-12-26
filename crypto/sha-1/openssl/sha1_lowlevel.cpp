// OpenSSL low-level SHA-1 API (openssl/sha.h). SHA1_Init / SHA1_Update / SHA1_Final / SHA1_Transform are
// OSSL_DEPRECATEDIN_3_0; the one-shot SHA1() is NOT deprecated. The context type is SHA_CTX (no "1"), shared with the
// removed SHA-0 functions. BoringSSL and LibreSSL keep the same names undeprecated. The same names are also used by
// Apple CommonCrypto (#define SHA1_Init CC_SHA1_Init under COMMON_DIGEST_FOR_OPENSSL) and wolfSSL's OpenSSL compat layer.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_oneshot                  | SHA1(data, len, out)                        | CryptoFunction=digest
//   SHA-1 | sha1_streaming                | SHA1_Init / SHA1_Update / SHA1_Final        | CryptoFunction=digest
//   SHA-1 | Sha1Hasher (class member)     | SHA_CTX member + SHA1_Init in ctor          | CryptoFunction=digest
//   SHA-1 | sha1_heap_context             | std::make_unique<SHA_CTX>() + SHA1_Init     | CryptoFunction=digest
//   SHA-1 | sha1_compress_block           | SHA1_Transform                              | CryptoFunction=digest
//   SHA-1 | websocket_accept_key          | SHA1(...) for the RFC 6455 Sec-WebSocket-Accept value | CryptoFunction=digest
// Expected NOT detected:
//   SHA_DIGEST_LENGTH                   | buffer-size constant (20); appears next to real uses, not a use on its own
//   SHA_CTX alone                       | context type, shared with SHA-0; only together with SHA1_* calls
//   SHA_CBLOCK / SHA_LBLOCK / SHA_LONG  | constants/typedefs

#include <openssl/sha.h>

#include <array>
#include <memory>
#include <string>

std::array<unsigned char, SHA_DIGEST_LENGTH> sha1_oneshot(const std::string &data)
{
    std::array<unsigned char, SHA_DIGEST_LENGTH> out{};
    SHA1(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

void sha1_streaming(const std::string &a, const std::string &b, unsigned char out[SHA_DIGEST_LENGTH])
{
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, a.data(), a.size());
    SHA1_Update(&ctx, b.data(), b.size());
    SHA1_Final(out, &ctx);
}

class Sha1Hasher
{
public:
    Sha1Hasher() { SHA1_Init(&ctx_); }
    void add(const std::string &data) { SHA1_Update(&ctx_, data.data(), data.size()); }
    std::array<unsigned char, SHA_DIGEST_LENGTH> finish()
    {
        std::array<unsigned char, SHA_DIGEST_LENGTH> out{};
        SHA1_Final(out.data(), &ctx_);
        return out;
    }

private:
    SHA_CTX ctx_{};
};

std::array<unsigned char, SHA_DIGEST_LENGTH> sha1_heap_context(const std::string &data)
{
    auto ctx = std::make_unique<SHA_CTX>();
    SHA1_Init(ctx.get());
    SHA1_Update(ctx.get(), data.data(), data.size());
    std::array<unsigned char, SHA_DIGEST_LENGTH> out{};
    SHA1_Final(out.data(), ctx.get());
    return out;
}

void sha1_compress_block(SHA_CTX *ctx, const unsigned char block[SHA_CBLOCK])
{
    SHA1_Transform(ctx, block);
}

std::string websocket_accept_key(const std::string &client_key)
{
    static const std::string kGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const std::string joined = client_key + kGuid;
    unsigned char digest[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char *>(joined.data()), joined.size(), digest);
    return std::string(reinterpret_cast<const char *>(digest), sizeof(digest));
}
