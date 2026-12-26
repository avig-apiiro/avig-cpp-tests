// brainhub/SHA3IUF (Andrey Jivsov, public domain; vendored as "sha3.h" + sha3.c, also the base of many Ethereum
// wallets). SHA3-256 = sha3_Init256 (or sha3_Init(ctx, 256)) followed by sha3_Update / sha3_Finalize WITHOUT
// sha3_SetFlags(ctx, SHA3_FLAGS_KECCAK); one-shot sha3_HashBuffer(256, SHA3_FLAGS_NONE, ...).
// The context type sha3_context, sha3_Update and sha3_Finalize are shared by SHA3-256/384/512 AND by Keccak - only the
// init call (bit size) plus the absence of the Keccak flag decides. See not_sha3_256.cpp.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | sha3iuf_streaming      | sha3_Init256                                  | CryptoFunction=digest
//   SHA3-256 | sha3iuf_generic_init   | sha3_Init(&ctx, 256)                          | CryptoFunction=digest
//   SHA3-256 | sha3iuf_oneshot        | sha3_HashBuffer(256, SHA3_FLAGS_NONE, ...)    | CryptoFunction=digest
//   SHA3-256 | Sha3Stream (ctor)      | sha3_Init256 on a class member                | CryptoFunction=digest
// Expected NOT detected:
//   sha3_Update / sha3_Finalize / sha3_context | shared by every size and by Keccak

#include <cstddef> // upstream sha3.h uses size_t without including <stddef.h>

#include "sha3.h"

#include <cstring>
#include <string>
#include <vector>

std::vector<unsigned char> sha3iuf_streaming(const std::string &data)
{
    sha3_context ctx;
    sha3_Init256(&ctx);
    sha3_Update(&ctx, data.data(), data.size());
    const auto *hash = static_cast<const unsigned char *>(sha3_Finalize(&ctx));
    return {hash, hash + 32};
}

std::vector<unsigned char> sha3iuf_generic_init(const std::string &data)
{
    sha3_context ctx;
    if (sha3_Init(&ctx, 256) != SHA3_RETURN_OK) {
        return {};
    }
    sha3_Update(&ctx, data.data(), data.size());
    const auto *hash = static_cast<const unsigned char *>(sha3_Finalize(&ctx));
    return {hash, hash + 32};
}

std::vector<unsigned char> sha3iuf_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(32);
    sha3_HashBuffer(256, SHA3_FLAGS_NONE, data.data(), static_cast<unsigned>(data.size()), out.data(),
                    static_cast<unsigned>(out.size()));
    return out;
}

class Sha3Stream
{
public:
    Sha3Stream() { sha3_Init256(&ctx_); }
    void feed(const void *data, size_t len) { sha3_Update(&ctx_, data, len); }
    std::vector<unsigned char> finish()
    {
        const auto *hash = static_cast<const unsigned char *>(sha3_Finalize(&ctx_));
        return {hash, hash + 32};
    }

private:
    sha3_context ctx_{};
};
