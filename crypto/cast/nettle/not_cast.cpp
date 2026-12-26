// False-positive traps for CAST detection in Nettle code.
//
// Expected EncryptionAlgorithm usages:
//   (none for CAST in this file)
// Expected NOT detected:
//   nettle_camellia128 / camellia128_set_encrypt_key (nettle/camellia.h) | Camellia, starts with "ca"
//   cbc_encrypt(..., des3_encrypt, ...) / cmac64_set_key(..., des3_encrypt) | generic mode/MAC over 3DES, not CAST
//   blowfish_encrypt (nettle/blowfish.h)                                | another 64-bit cipher
//   reinterpret_cast<nettle_cipher_func *> / static_cast<size_t>        | C++ cast operators (Nettle code needs many of them)

#include <nettle/blowfish.h>
#include <nettle/camellia.h>
#include <nettle/cbc.h>
#include <nettle/cmac.h>
#include <nettle/des.h>
#include <nettle/nettle-meta.h>

#include <vector>

void camellia(const uint8_t key[16], uint8_t block[16])
{
    struct camellia128_ctx ctx;
    camellia128_set_encrypt_key(&ctx, key);
    camellia128_crypt(&ctx, 16, block, block);
    const struct nettle_cipher *meta = &nettle_camellia128;
    (void)meta;
}

std::vector<uint8_t> des3_cbc_and_cmac(const uint8_t key[DES3_KEY_SIZE], uint8_t iv[DES3_BLOCK_SIZE],
                                       const std::vector<uint8_t> &padded, uint8_t tag[CMAC64_DIGEST_SIZE])
{
    struct des3_ctx ctx;
    des3_set_key(&ctx, key);
    auto *f = reinterpret_cast<nettle_cipher_func *>(des3_encrypt);
    std::vector<uint8_t> out(padded.size());
    cbc_encrypt(&ctx, f, DES3_BLOCK_SIZE, iv, static_cast<size_t>(padded.size()), out.data(), padded.data());
    struct cmac64_key mkey;
    struct cmac64_ctx mctx;
    cmac64_set_key(&mkey, &ctx, f);
    cmac64_init(&mctx);
    cmac64_update(&mctx, &ctx, f, out.size(), out.data());
    cmac64_digest(&mctx, &mkey, &ctx, f, tag);
    return out;
}

void blowfish(const uint8_t key[16], uint8_t block[8])
{
    struct blowfish_ctx ctx;
    blowfish_set_key(&ctx, 16, key);
    blowfish_encrypt(&ctx, 8, block, block);
}
