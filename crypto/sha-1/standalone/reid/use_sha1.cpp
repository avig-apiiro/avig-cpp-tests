// Uses of the vendored Steve Reid SHA-1 (sha1.h in this directory). The include is a project-relative "sha1.h"
// (any directory: "sha1.h", "util/sha1.h", "third_party/sha1/sha1.h"; BSD: <sha1.h>). Function names are distinctive
// (SHA1Init/SHA1Update/SHA1Final have no non-SHA-1 meaning). The clibs one-shot SHA1(hash_out, str, len) has the same
// name as OpenSSL's SHA1(d, n, md) but a different argument order - both are SHA-1, so a name-only rule is still right.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_digest                   | SHA1Init / SHA1Update / SHA1Final           | CryptoFunction=digest
//   SHA-1 | sha1_oneshot                  | SHA1(hash_out, str, len)                    | CryptoFunction=digest
//   SHA-1 | Sha1Stream (class member)     | SHA1_CTX member + SHA1Init in ctor          | CryptoFunction=digest
//   SHA-1 | sha1_compress                 | SHA1Transform                               | CryptoFunction=digest
//   SHA-1 | websocket_accept_key          | SHA1Init / SHA1Update / SHA1Final (RFC 6455 handshake) | CryptoFunction=digest
// Expected NOT detected:
//   SHA1_CTX alone                      | type; sha1dc (git) reuses the name with SHA1DC* functions (still SHA-1, but match calls not the type)

#include "sha1.h"

#include <cstring>
#include <string>

std::string sha1_digest(const std::string &data)
{
    SHA1_CTX ctx;
    SHA1Init(&ctx);
    SHA1Update(&ctx, reinterpret_cast<const unsigned char *>(data.data()), static_cast<uint32_t>(data.size()));
    unsigned char digest[20];
    SHA1Final(digest, &ctx);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}

std::string sha1_oneshot(const std::string &data)
{
    char out[21] = {0};
    SHA1(out, data.c_str(), static_cast<uint32_t>(data.size()));
    return std::string(out, 20);
}

class Sha1Stream {
public:
    Sha1Stream() { SHA1Init(&ctx_); }

    void add(const std::string &chunk)
    {
        SHA1Update(&ctx_, reinterpret_cast<const unsigned char *>(chunk.data()), static_cast<uint32_t>(chunk.size()));
    }

    std::string finish()
    {
        unsigned char digest[20];
        SHA1Final(digest, &ctx_);
        return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
    }

private:
    SHA1_CTX ctx_;
};

void sha1_compress(uint32_t state[5], const unsigned char block[64])
{
    SHA1Transform(state, block);
}

std::string websocket_accept_key(const std::string &client_key)
{
    static const char kGuid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    SHA1_CTX ctx;
    SHA1Init(&ctx);
    SHA1Update(&ctx, reinterpret_cast<const unsigned char *>(client_key.data()),
               static_cast<uint32_t>(client_key.size()));
    SHA1Update(&ctx, reinterpret_cast<const unsigned char *>(kGuid), static_cast<uint32_t>(std::strlen(kGuid)));
    unsigned char digest[20];
    SHA1Final(digest, &ctx);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}
