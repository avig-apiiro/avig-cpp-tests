// Nettle (GnuTLS's crypto library) SHA-512/256, checked against local Homebrew Nettle 4.0 (nettle/sha2.h,
// nettle/nettle-meta.h). Functions: sha512_256_init (macro for nettle_sha512_256_init), sha512_256_digest (macro for
// nettle_sha512_256_digest), and sha512_256_update, which is `#define sha512_256_update nettle_sha512_update` - the
// SHA-512 update, shared; label by the source text. Context: `struct sha512_256_ctx` = `#define sha512_256_ctx
// sha512_ctx` (shared). Generic descriptor: `const struct nettle_hash nettle_sha512_256` (name "sha512_256"), found
// by nettle_lookup_hash("sha512_256") (exact strcmp; "SHA512_256" / "sha512-256" return NULL - verified at runtime)
// and listed in nettle_get_hashes(). Nettle has no hmac_sha512_256_* / pbkdf2_hmac_sha512_256 helpers; HMAC with it
// goes through the generic Nettle 3.x HMAC_SET_KEY(&ctx, &nettle_sha512_256, ...) macros (removed in 4.0).
// Nettle 3.x digest functions take an extra `size_t length` argument: sha512_256_digest(ctx, length, digest).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_oneshot        | sha512_256_init / sha512_256_update / sha512_256_digest | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Hasher::ctor    | sha512_256_init (struct sha512_256_ctx class member)    | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Hasher::update  | sha512_256_update                                       | CryptoFunction=digest
//   SHA-512/256 | Sha512_256Hasher::finish  | sha512_256_digest                                       | CryptoFunction=digest
//   SHA-512/256 | sha512_256_via_descriptor | nettle_sha512_256 (struct nettle_hash, used through ->init/->update/->digest) | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_name        | nettle_lookup_hash("sha512_256")                        | CryptoFunction=digest
// Expected NOT detected:
//   struct sha512_ctx / sha512_update | shared with SHA-384, SHA-512, SHA-512/224
//   SHA512_256_DIGEST_SIZE            | constant

#include <nettle/nettle-meta.h>
#include <nettle/sha2.h>

#include <memory>
#include <string>
#include <vector>

std::vector<uint8_t> sha512_256_oneshot(const std::string &data)
{
    struct sha512_256_ctx ctx;
    sha512_256_init(&ctx);
    sha512_256_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(SHA512_256_DIGEST_SIZE);
    sha512_256_digest(&ctx, out.data());
    return out;
}

class Sha512_256Hasher {
public:
    Sha512_256Hasher()
    {
        sha512_256_init(&ctx_);
    }

    void update(const std::string &chunk)
    {
        sha512_256_update(&ctx_, chunk.size(), reinterpret_cast<const uint8_t *>(chunk.data()));
    }

    std::vector<uint8_t> finish()
    {
        std::vector<uint8_t> out(SHA512_256_DIGEST_SIZE);
        sha512_256_digest(&ctx_, out.data());
        return out;
    }

private:
    struct sha512_256_ctx ctx_ {};
};

namespace {

std::vector<uint8_t> hash_with(const struct nettle_hash *hash, const std::string &data)
{
    auto ctx = std::make_unique<uint8_t[]>(hash->context_size);
    hash->init(ctx.get());
    hash->update(ctx.get(), data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(hash->digest_size);
    hash->digest(ctx.get(), out.data());
    return out;
}

} // namespace

std::vector<uint8_t> sha512_256_via_descriptor(const std::string &data)
{
    return hash_with(&nettle_sha512_256, data);
}

std::vector<uint8_t> sha512_256_by_name(const std::string &data)
{
    const struct nettle_hash *hash = nettle_lookup_hash("sha512_256");
    return hash_with(hash, data);
}
