// Olivier Gay's sha2.c / sha2.h (FIPS 180-2 SHA-224/256/384/512 in one file; vendored widely). C API, global
// namespace. Include is a project-relative "sha2.h" (Import `sha2`, any directory) - the same file declares all four
// SHA-2 sizes, so the include alone is not SHA-512. TRAP: `typedef sha512_ctx sha384_ctx;` - a sha512_ctx variable may
// hold a SHA-384 state, so only sha512_init / sha512() decide (sha384_init on a sha512_ctx is SHA-384).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_oneshot                | sha512(message, len, digest)                  | CryptoFunction=digest
//   SHA-512 | sha512_streaming              | sha512_init (then sha512_update / sha512_final) | CryptoFunction=digest
//   SHA-512 | salted_password_hash          | sha512_init on a std::unique_ptr<sha512_ctx>  | CryptoFunction=digest
// Expected NOT detected:
//   sha512_ctx                            | context type shared with SHA-384 (typedef sha512_ctx sha384_ctx)
//   SHA512_DIGEST_SIZE / SHA512_BLOCK_SIZE | constants
//   sha384_init / sha384 in sha384_on_sha512_ctx | SHA-384 on the sha512_ctx type

#include "sha2.h"

#include <array>
#include <memory>
#include <string>

using Digest = std::array<unsigned char, SHA512_DIGEST_SIZE>;

Digest sha512_oneshot(const std::string &message)
{
    Digest out{};
    sha512(reinterpret_cast<const uint8 *>(message.data()), message.size(), out.data());
    return out;
}

Digest sha512_streaming(const std::string &a, const std::string &b)
{
    sha512_ctx ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, reinterpret_cast<const uint8 *>(a.data()), a.size());
    sha512_update(&ctx, reinterpret_cast<const uint8 *>(b.data()), b.size());
    Digest out{};
    sha512_final(&ctx, out.data());
    return out;
}

Digest salted_password_hash(const std::string &salt, const std::string &password)
{
    auto ctx = std::make_unique<sha512_ctx>();
    sha512_init(ctx.get());
    sha512_update(ctx.get(), reinterpret_cast<const uint8 *>(salt.data()), salt.size());
    sha512_update(ctx.get(), reinterpret_cast<const uint8 *>(password.data()), password.size());
    Digest out{};
    sha512_final(ctx.get(), out.data());
    return out;
}

std::array<unsigned char, SHA384_DIGEST_SIZE> sha384_on_sha512_ctx(const std::string &message)
{
    sha512_ctx ctx;
    sha384_init(&ctx);
    sha384_update(&ctx, reinterpret_cast<const uint8 *>(message.data()), message.size());
    std::array<unsigned char, SHA384_DIGEST_SIZE> out{};
    sha384_final(&ctx, out.data());
    return out;
}
