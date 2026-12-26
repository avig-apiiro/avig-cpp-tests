// Nettle CAST-128 (nettle/cast128.h). The algorithm is named by the function names cast5_set_key (variable key,
// 5..16 bytes), cast128_set_key (fixed 16-byte key), cast128_encrypt / cast128_decrypt (raw ECB blocks), the context
// type struct cast128_ctx, and the cipher-meta object nettle_cast128 (nettle/nettle-meta.h, name "cast128").
// Each public name is a #define of a nettle_-prefixed symbol (cast128_encrypt -> nettle_cast128_encrypt).
// Modes are generic (cbc_encrypt / cfb_encrypt / ctr_crypt / cmac64_*) and receive cast128_encrypt as a function
// pointer, so the mode is the generic function and the algorithm is its function-pointer argument. Nettle has no CAST-256.
// Unlike nettle/blowfish.h, nettle/cast128.h declares nothing but CAST-128, so the include alone is a safe signal.
//
// Expected EncryptionAlgorithm usages:
//   CAST | set_key_variable             | cast5_set_key(&ctx, 10, key)                   | KeyLength=80 (length arg, bytes; <= 80-bit keys use 12 rounds)
//   CAST | set_key_fixed                | cast128_set_key(&ctx, key)                     | KeyLength=128 (CAST128_KEY_SIZE)
//   CAST | ecb_blocks                   | cast128_encrypt / cast128_decrypt              | Mode=ECB (raw blocks)
//   CAST | cbc_encrypt_with_cast        | cbc_encrypt(&ctx, (nettle_cipher_func *)cast128_encrypt, CAST128_BLOCK_SIZE, ...) | Mode=CBC
//   CAST | cbc_macro                    | CBC_CTX(struct cast128_ctx, CAST128_BLOCK_SIZE) + CBC_ENCRYPT(&c, cast128_encrypt, ...) | Mode=CBC (stretch: macro expansion)
//   CAST | cfb_and_ctr                  | cfb_encrypt(..., cast128_encrypt, ...)          | Mode=CFB
//   CAST | cfb_and_ctr                  | ctr_crypt(..., cast128_encrypt, ...)            | Mode=CTR
//   CAST | cmac64_tag                   | cmac64_set_key(&key, &ctx, cast128_encrypt)     | CryptoFunction=MAC
//   CAST | meta_object                  | nettle_cast128 (struct nettle_cipher)          | (algorithm only)
//   CAST | prefixed_names               | nettle_cast5_set_key / nettle_cast128_encrypt  | KeyLength=128
//   CAST | NettleCast::NettleCast       | cast5_set_key via std::unique_ptr<cast128_ctx> | KeyLength=runtime
// Expected NOT detected:
//   cbc_encrypt / cfb_encrypt / ctr_crypt / cmac64_* themselves | generic; only the cast128_encrypt argument names the algorithm
//   CAST128_BLOCK_SIZE / CAST5_MIN_KEY_SIZE / CAST5_MAX_KEY_SIZE constants alone | constants; the call in the same function is the signal
//   reinterpret_cast<nettle_cipher_func *> / static_cast<size_t> | C++ cast operators

#include <nettle/cast128.h>
#include <nettle/cbc.h>
#include <nettle/cfb.h>
#include <nettle/cmac.h>
#include <nettle/ctr.h>
#include <nettle/nettle-meta.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

void set_key_variable(struct cast128_ctx *ctx, const uint8_t key[10])
{
    cast5_set_key(ctx, 10, key);
}

void set_key_fixed(struct cast128_ctx *ctx, const uint8_t key[CAST128_KEY_SIZE])
{
    cast128_set_key(ctx, key);
}

void ecb_blocks(const struct cast128_ctx *ctx, uint8_t *buf, size_t len)
{
    cast128_encrypt(ctx, len, buf, buf);
    cast128_decrypt(ctx, len, buf, buf);
}

std::vector<uint8_t> cbc_encrypt_with_cast(const uint8_t key[16], uint8_t iv[CAST128_BLOCK_SIZE],
                                           const std::vector<uint8_t> &padded)
{
    struct cast128_ctx ctx;
    cast128_set_key(&ctx, key);
    std::vector<uint8_t> out(padded.size());
    cbc_encrypt(&ctx, reinterpret_cast<nettle_cipher_func *>(cast128_encrypt), CAST128_BLOCK_SIZE, iv, padded.size(),
                out.data(), padded.data());
    return out;
}

struct CastCbc CBC_CTX(struct cast128_ctx, CAST128_BLOCK_SIZE);

void cbc_macro(const uint8_t key[16], const uint8_t iv[CAST128_BLOCK_SIZE], uint8_t *buf, size_t len)
{
    struct CastCbc c;
    cast128_set_key(&c.ctx, key);
    CBC_SET_IV(&c, iv);
    CBC_ENCRYPT(&c, cast128_encrypt, len, buf, buf);
}

void cfb_and_ctr(const struct cast128_ctx *ctx, uint8_t iv[CAST128_BLOCK_SIZE], uint8_t *buf, size_t len)
{
    cfb_encrypt(ctx, reinterpret_cast<nettle_cipher_func *>(cast128_encrypt), CAST128_BLOCK_SIZE, iv, len, buf, buf);
    ctr_crypt(ctx, reinterpret_cast<nettle_cipher_func *>(cast128_encrypt), CAST128_BLOCK_SIZE, iv, len, buf, buf);
}

void cmac64_tag(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t tag[CMAC64_DIGEST_SIZE])
{
    struct cast128_ctx ctx;
    struct cmac64_key mkey;
    struct cmac64_ctx mctx;
    auto *f = reinterpret_cast<nettle_cipher_func *>(cast128_encrypt);
    cast128_set_key(&ctx, key);
    cmac64_set_key(&mkey, &ctx, f);
    cmac64_init(&mctx);
    cmac64_update(&mctx, &ctx, f, len, msg);
    cmac64_digest(&mctx, &mkey, &ctx, f, tag);
}

std::string meta_object(const uint8_t key[16], uint8_t block[8])
{
    const struct nettle_cipher *cipher = &nettle_cast128;
    std::vector<uint8_t> ctx(cipher->context_size);
    cipher->set_encrypt_key(ctx.data(), key);
    cipher->encrypt(ctx.data(), cipher->block_size, block, block);
    return cipher->name;
}

void prefixed_names(struct cast128_ctx *ctx, const uint8_t key[16], uint8_t block[8])
{
    nettle_cast5_set_key(ctx, 16, key);
    nettle_cast128_encrypt(ctx, 8, block, block);
}

class NettleCast {
public:
    explicit NettleCast(const std::string &key)
        : ctx_(std::make_unique<cast128_ctx>())
    {
        cast5_set_key(ctx_.get(), static_cast<size_t>(key.size()), reinterpret_cast<const uint8_t *>(key.data()));
    }

    void encrypt_blocks(uint8_t *buf, size_t len) const { cast128_encrypt(ctx_.get(), len, buf, buf); }

private:
    std::unique_ptr<cast128_ctx> ctx_;
};
