// OpenSSL low-level SHA-512 API (openssl/sha.h; BoringSSL also openssl/sha2.h). SHA512_Init/Update/Final/Transform
// are OSSL_DEPRECATEDIN_3_0 (not deprecated in BoringSSL/LibreSSL); the one-shot SHA512() is NOT deprecated in 3.x
// (BoringSSL: static inline). The context type SHA512_CTX is shared with SHA-384 (SHA384_Init takes a SHA512_CTX) and,
// in BoringSSL, with SHA-512/256 (SHA512_256_Init). Only the *Init* (or the one-shot) decides the algorithm:
// SHA512_Init + SHA384_Update + SHA384_Final yields a SHA-512 digest, SHA384_Init + SHA512_Update + SHA512_Final a
// SHA-384 one (verified against libcrypto 3.5.2). So: match SHA512_Init and SHA512(); do NOT match SHA512_CTX,
// SHA512_Update, SHA512_Final, SHA512_Transform on their own (they also run SHA-384 - see the SHA-384 research).
// The same SHA512_Init / SHA512_Update / SHA512_Final names come from Aaron Gifford's sha2.c, FreeBSD libmd
// <sha512.h>, Apple CommonCrypto under COMMON_DIGEST_FOR_OPENSSL and wolfSSL's OpenSSL compat layer, so a name-only
// rule for SHA512_Init covers those too.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_oneshot               | SHA512(data, len, out)                         | CryptoFunction=digest
//   SHA-512 | sha512_streaming             | SHA512_Init                                    | CryptoFunction=digest
//   SHA-512 | Sha512Hasher (class member)  | SHA512_Init in ctor (member is SHA512_CTX)     | CryptoFunction=digest
//   SHA-512 | sha512_heap_context          | std::make_unique<SHA512_CTX>() + SHA512_Init   | CryptoFunction=digest
//   SHA-512 | sha512_init_sha384_finish    | SHA512_Init (then SHA384_Update/SHA384_Final)  | CryptoFunction=digest
//   SHA-512 | sha512_one_block             | SHA512_Init (then SHA512_Transform)            | CryptoFunction=digest
// Expected NOT detected:
//   SHA512_CTX                          | shared SHA-384/SHA-512(/SHA-512/256 in BoringSSL) context type
//   SHA512_Update / SHA512_Final / SHA512_Transform | shared plumbing; redundant next to SHA512_Init, and wrong after SHA384_Init
//   SHA384_Update / SHA384_Final in sha512_init_sha384_finish | the ctx was initialised for SHA-512; NOT SHA-384
//   SHA512_DIGEST_LENGTH / SHA512_CBLOCK | constants; appear next to real uses, not a use on their own

#include <openssl/sha.h>

#include <array>
#include <cstdio>
#include <memory>
#include <string>

std::array<unsigned char, SHA512_DIGEST_LENGTH> sha512_oneshot(const std::string &data)
{
    std::array<unsigned char, SHA512_DIGEST_LENGTH> out{};
    SHA512(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

std::array<unsigned char, SHA512_DIGEST_LENGTH> sha512_streaming(std::FILE *file)
{
    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    unsigned char buffer[4096];
    size_t n = 0;
    while ((n = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
        SHA512_Update(&ctx, buffer, n);
    }
    std::array<unsigned char, SHA512_DIGEST_LENGTH> out{};
    SHA512_Final(out.data(), &ctx);
    return out;
}

class Sha512Hasher {
public:
    Sha512Hasher()
    {
        SHA512_Init(&ctx_);
    }

    void add(const std::string &chunk)
    {
        SHA512_Update(&ctx_, chunk.data(), chunk.size());
    }

    std::string hex()
    {
        unsigned char digest[SHA512_DIGEST_LENGTH];
        SHA512_Final(digest, &ctx_);
        char text[2 * SHA512_DIGEST_LENGTH + 1];
        for (int i = 0; i < SHA512_DIGEST_LENGTH; ++i) {
            std::snprintf(text + 2 * i, 3, "%02x", digest[i]);
        }
        return std::string(text, 2 * SHA512_DIGEST_LENGTH);
    }

private:
    SHA512_CTX ctx_{};
};

std::unique_ptr<SHA512_CTX> sha512_heap_context()
{
    auto ctx = std::make_unique<SHA512_CTX>();
    SHA512_Init(ctx.get());
    return ctx;
}

std::array<unsigned char, SHA512_DIGEST_LENGTH> sha512_init_sha384_finish(const std::string &data)
{
    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    SHA384_Update(&ctx, data.data(), data.size());
    std::array<unsigned char, SHA512_DIGEST_LENGTH> out{};
    SHA384_Final(out.data(), &ctx);
    return out;
}

void sha512_one_block(const unsigned char block[SHA512_CBLOCK], unsigned long long state_out[8])
{
    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    SHA512_Transform(&ctx, block);
    for (int i = 0; i < 8; ++i) {
        state_out[i] = ctx.h[i];
    }
}
