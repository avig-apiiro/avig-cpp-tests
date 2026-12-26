// False-positive traps for Nettle SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   sha512_init / sha512_update / sha512_digest | plain SHA-512 (sha512_update is also what sha512_256_update expands to)
//   sha512_224_init / sha512_224_digest / nettle_sha512_224 | SHA-512/224
//   sha256_init / sha256_digest / nettle_sha256 | SHA-256
//   sha3_256_init / sha3_256_digest             | SHA3-256
//   streebog256_init / streebog256_digest       | Streebog-256 (GOST, 512-bit state truncated to 256)
//   nettle_lookup_hash("sha512-256")            | not a Nettle name (NULL)

#include <nettle/nettle-meta.h>
#include <nettle/sha2.h>
#include <nettle/sha3.h>
#include <nettle/streebog.h>

#include <string>
#include <vector>

std::vector<uint8_t> sha512_plain(const std::string &data)
{
    struct sha512_ctx ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(SHA512_DIGEST_SIZE);
    sha512_digest(&ctx, out.data());
    return out;
}

std::vector<uint8_t> sha512_224(const std::string &data)
{
    struct sha512_224_ctx ctx;
    sha512_224_init(&ctx);
    sha512_224_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(SHA512_224_DIGEST_SIZE);
    sha512_224_digest(&ctx, out.data());
    return out;
}

const struct nettle_hash *other_descriptors(int which)
{
    return which == 0 ? &nettle_sha512_224 : &nettle_sha256;
}

std::vector<uint8_t> sha3_256(const std::string &data)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(SHA3_256_DIGEST_SIZE);
    sha3_256_digest(&ctx, out.data());
    return out;
}

std::vector<uint8_t> streebog_256(const std::string &data)
{
    struct streebog256_ctx ctx;
    streebog256_init(&ctx);
    streebog256_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(STREEBOG256_DIGEST_SIZE);
    streebog256_digest(&ctx, out.data());
    return out;
}

const struct nettle_hash *wrong_name()
{
    return nettle_lookup_hash("sha512-256");
}
