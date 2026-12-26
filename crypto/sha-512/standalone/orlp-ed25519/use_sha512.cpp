// orlp/ed25519's sha512.h (LibTomCrypt-derived; vendored with the ed25519 library and on its own). C API, global
// namespace: context type sha512_context, functions sha512_init / sha512_update / sha512_final and the one-shot
// sha512(message, len, out). Include is a project-relative "sha512.h" (Import `sha512`, any directory, e.g.
// `ed25519/src/sha512`). sha512_init / sha512() are also the names of Olivier Gay's sha2.h and of Nettle's macros -
// all of them SHA-512, so a name rule needs no disambiguation. The ed25519_* functions of the same library hash with
// sha512() internally and are NOT SHA-512 uses (see ../not_sha512.cpp).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_oneshot                | sha512(message, len, out)                     | CryptoFunction=digest
//   SHA-512 | sha512_streaming              | sha512_init (then sha512_update / sha512_final) | CryptoFunction=digest
//   SHA-512 | Sha512Stream (member)         | sha512_init in ctor on a sha512_context member | CryptoFunction=digest
//   SHA-512 | sha512_via_function_pointer   | sha512 (address taken into a std::function)    | CryptoFunction=digest
// Expected NOT detected:
//   sha512_context                        | context type (redundant next to sha512_init)
//   sha512_update / sha512_final          | redundant; sha512_init decides (kept as optional matches - they are SHA-512-only here)

#include "sha512.h"

#include <array>
#include <functional>
#include <string>
#include <vector>

using Digest = std::array<unsigned char, 64>;

Digest sha512_oneshot(const std::string &message)
{
    Digest out{};
    sha512(reinterpret_cast<const unsigned char *>(message.data()), message.size(), out.data());
    return out;
}

Digest sha512_streaming(const std::vector<std::string> &chunks)
{
    sha512_context ctx;
    sha512_init(&ctx);
    for (const auto &chunk : chunks) {
        sha512_update(&ctx, reinterpret_cast<const unsigned char *>(chunk.data()), chunk.size());
    }
    Digest out{};
    sha512_final(&ctx, out.data());
    return out;
}

class Sha512Stream {
public:
    Sha512Stream()
    {
        sha512_init(&ctx_);
    }

    void write(const unsigned char *data, size_t len)
    {
        sha512_update(&ctx_, data, len);
    }

    Digest finish()
    {
        Digest out{};
        sha512_final(&ctx_, out.data());
        return out;
    }

private:
    sha512_context ctx_{};
};

Digest sha512_via_function_pointer(const std::string &message)
{
    std::function<int(const unsigned char *, size_t, unsigned char *)> hash = sha512;
    Digest out{};
    hash(reinterpret_cast<const unsigned char *>(message.data()), message.size(), out.data());
    return out;
}
