// Nettle false-positive traps for SHAKE256: the SHA3-256 path uses the same ctx / init / update.
// Nettle 4.0 dropped the length argument of every *_digest function (sha3_256_digest(ctx, out)); the *_shake functions
// keep theirs.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | use_sha3_256_digest     | sha3_256_digest                         | (SHA3-256 label, not SHAKE256)
//   SHAKE128 | use_shake128            | sha3_128_shake (Nettle 3.10+)           | (SHAKE128 label, not SHAKE256)
// Expected NOT detected:
//   sha3_256_init / sha3_256_update / struct sha3_256_ctx | shared with SHA3-256; here finished by sha3_256_digest
//   sha3_256_shake in a comment / "sha3_256_shake" string (shake_function_name) | text, not a call

#include <nettle/sha3.h>
#include <nettle/version.h>

#include <string>
#include <vector>

std::vector<uint8_t> use_sha3_256_digest(const std::string &data)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(SHA3_256_DIGEST_SIZE);
#if NETTLE_VERSION_MAJOR >= 4
    sha3_256_digest(&ctx, out.data());
#else
    sha3_256_digest(&ctx, out.size(), out.data());
#endif
    return out;
}

std::vector<uint8_t> use_shake128(const std::string &data)
{
    struct sha3_128_ctx ctx;
    sha3_128_init(&ctx);
    sha3_128_update(&ctx, data.size(), reinterpret_cast<const uint8_t *>(data.data()));
    std::vector<uint8_t> out(32);
    sha3_128_shake(&ctx, out.size(), out.data());
    return out;
}

// sha3_256_shake is mentioned in this comment only.
const char *shake_function_name()
{
    return "sha3_256_shake";
}
