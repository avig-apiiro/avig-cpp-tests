// OpenSSL low-level SHA-384 API (openssl/sha.h; BoringSSL also openssl/sha2.h). SHA384_Init/Update/Final are
// OSSL_DEPRECATEDIN_3_0 (not deprecated in BoringSSL); the one-shot SHA384() is NOT deprecated in 3.x.
// TRAP: there is no SHA384_CTX in OpenSSL/BoringSSL - SHA-384 runs on the SHA-512 context type SHA512_CTX, and
// only the *Init* (or the one-shot) decides the algorithm: SHA384_Init + SHA512_Update + SHA512_Final yields a
// SHA-384 digest, SHA512_Init + SHA384_Update + SHA384_Final yields SHA-512 (both verified against libcrypto 3.5.2).
// So SHA512_CTX must match neither SHA-384 nor SHA-512, and SHA512_Update / SHA512_Final / SHA512_Transform must not
// be read as SHA-512. The same SHA384_Init / SHA384_Update / SHA384_Final names come from Aaron Gifford's sha2.c
// (there with `typedef SHA512_CTX SHA384_CTX`), FreeBSD libmd <sha384.h> (SHA384_CTX), Apple CommonCrypto under
// COMMON_DIGEST_FOR_OPENSSL, and wolfSSL's OpenSSL compat layer - so a name-only rule covers those too.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_oneshot               | SHA384(data, len, out)                         | CryptoFunction=digest
//   SHA-384 | sha384_streaming             | SHA384_Init / SHA384_Update / SHA384_Final     | CryptoFunction=digest
//   SHA-384 | Sha384Hasher (class member)  | SHA384_Init in ctor (member is SHA512_CTX)     | CryptoFunction=digest
//   SHA-384 | sha384_heap_context          | std::make_unique<SHA512_CTX>() + SHA384_Init   | CryptoFunction=digest
//   SHA-384 | sha384_init_sha512_finish    | SHA384_Init (then SHA512_Update/SHA512_Final)  | CryptoFunction=digest
// Expected NOT detected:
//   SHA512_CTX                          | shared SHA-384/SHA-512 context type; says nothing on its own
//   SHA512_Update / SHA512_Final in sha384_init_sha512_finish | the ctx was initialised for SHA-384; NOT SHA-512
//   SHA384_DIGEST_LENGTH                | buffer-size constant; appears next to real uses, not a use on its own

#include <openssl/sha.h>

#include <array>
#include <cstdio>
#include <memory>
#include <string>

std::array<unsigned char, SHA384_DIGEST_LENGTH> sha384_oneshot(const std::string &data)
{
    std::array<unsigned char, SHA384_DIGEST_LENGTH> out{};
    SHA384(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

std::array<unsigned char, SHA384_DIGEST_LENGTH> sha384_streaming(std::FILE *file)
{
    SHA512_CTX ctx;
    SHA384_Init(&ctx);
    unsigned char buffer[4096];
    size_t n = 0;
    while ((n = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
        SHA384_Update(&ctx, buffer, n);
    }
    std::array<unsigned char, SHA384_DIGEST_LENGTH> out{};
    SHA384_Final(out.data(), &ctx);
    return out;
}

class Sha384Hasher {
public:
    Sha384Hasher()
    {
        SHA384_Init(&ctx_);
    }

    void add(const std::string &chunk)
    {
        SHA384_Update(&ctx_, chunk.data(), chunk.size());
    }

    std::string hex()
    {
        unsigned char digest[SHA384_DIGEST_LENGTH];
        SHA384_Final(digest, &ctx_);
        char text[2 * SHA384_DIGEST_LENGTH + 1];
        for (int i = 0; i < SHA384_DIGEST_LENGTH; ++i) {
            std::snprintf(text + 2 * i, 3, "%02x", digest[i]);
        }
        return std::string(text, 2 * SHA384_DIGEST_LENGTH);
    }

private:
    SHA512_CTX ctx_{};
};

std::unique_ptr<SHA512_CTX> sha384_heap_context()
{
    auto ctx = std::make_unique<SHA512_CTX>();
    SHA384_Init(ctx.get());
    return ctx;
}

std::array<unsigned char, SHA384_DIGEST_LENGTH> sha384_init_sha512_finish(const std::string &data)
{
    SHA512_CTX ctx;
    SHA384_Init(&ctx);
    SHA512_Update(&ctx, data.data(), data.size());
    unsigned char full[SHA512_DIGEST_LENGTH];
    SHA512_Final(full, &ctx);
    std::array<unsigned char, SHA384_DIGEST_LENGTH> out{};
    for (int i = 0; i < SHA384_DIGEST_LENGTH; ++i) {
        out[i] = full[i];
    }
    return out;
}
