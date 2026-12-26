// Brad Conte crypto-algorithms SHA-256 (C, public domain), vendored as "sha256.h"/"sha256.c". Lower-case free functions
// sha256_init / sha256_update / sha256_final on a SHA256_CTX. Note the clash: OpenSSL also has a SHA256_CTX type, and
// many other vendored C snippets use the same lower-case sha256_* names with different signatures - all of them are
// SHA-256, so the clash is harmless for labeling. Include is "sha256.h" in any directory (Import last segment `sha256`).
// SHA256_BLOCK_SIZE is 32 here (the digest size!), unlike every other library.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_buffer                 | sha256_init / sha256_update / sha256_final    | CryptoFunction=digest
//   SHA-256 | Sha256Context (ctor)          | sha256_init on a SHA256_CTX member            | CryptoFunction=digest
//   SHA-256 | Sha256Context::update         | sha256_update                                 | CryptoFunction=digest
//   SHA-256 | Sha256Context::digest         | sha256_final                                  | CryptoFunction=digest
// Expected NOT detected:
//   SHA256_BLOCK_SIZE / SHA256_CTX alone  | constant / type

#include "sha256.h"

#include <array>
#include <string>

std::array<BYTE, SHA256_BLOCK_SIZE> sha256_buffer(const std::string &text)
{
    SHA256_CTX ctx;
    std::array<BYTE, SHA256_BLOCK_SIZE> hash{};
    sha256_init(&ctx);
    sha256_update(&ctx, reinterpret_cast<const BYTE *>(text.data()), text.size());
    sha256_final(&ctx, hash.data());
    return hash;
}

class Sha256Context
{
public:
    Sha256Context() { sha256_init(&ctx_); }
    void update(const BYTE *data, size_t len) { sha256_update(&ctx_, data, len); }
    std::array<BYTE, SHA256_BLOCK_SIZE> digest()
    {
        std::array<BYTE, SHA256_BLOCK_SIZE> hash{};
        sha256_final(&ctx_, hash.data());
        return hash;
    }

private:
    SHA256_CTX ctx_{};
};
