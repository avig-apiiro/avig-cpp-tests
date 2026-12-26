// Mbed TLS 2.x (2.28 LTS, EOL since 2024-12 but still widespread in embedded C/C++) Blowfish. Blowfish was REMOVED in
// Mbed TLS 3.0 (mbedtls/blowfish.h and every MBEDTLS_*BLOWFISH* identifier are gone in 3.x/4.x and PSA has no Blowfish
// key type), so everything below is 2.x-only. Key length is a runtime argument in BITS (32..448).
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | ecb_block                    | mbedtls_blowfish_setkey                         | KeyLength=128 (keybits arg 128)
//   Blowfish | ecb_block                    | mbedtls_blowfish_crypt_ecb                      | Mode=ECB
//   Blowfish | cbc_buffer                   | mbedtls_blowfish_crypt_cbc                      | Mode=CBC KeyLength=448 (setkey 448)
//   Blowfish | cfb64_stream                 | mbedtls_blowfish_crypt_cfb64                    | Mode=CFB
//   Blowfish | ctr_stream                   | mbedtls_blowfish_crypt_ctr                      | Mode=CTR
//   Blowfish | ecb_block / cbc_buffer / ... | mbedtls_blowfish_init / mbedtls_blowfish_free   | (context lifecycle; Blowfish-only API)
//   Blowfish | generic_by_type              | mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_BLOWFISH_CBC) | Mode=CBC
//   Blowfish | generic_by_string            | mbedtls_cipher_info_from_string("BLOWFISH-CTR") | Mode=CTR
//   Blowfish | generic_by_values            | mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_BLOWFISH, 128, MBEDTLS_MODE_CFB) | Mode=CFB KeyLength=128
//   Blowfish | generic_ecb_setup            | MBEDTLS_CIPHER_BLOWFISH_ECB + mbedtls_cipher_setkey(..., 256, ...) | Mode=ECB KeyLength=256
//   Blowfish | BlowfishCtx (RAII)           | mbedtls_blowfish_init / setkey via std::unique_ptr<mbedtls_blowfish_context, deleter> | KeyLength=runtime
//   Blowfish | cipher_table                 | MBEDTLS_CIPHER_BLOWFISH_CFB64 (enum in a static table, no call) | Mode=CFB (stretch)
// Expected NOT detected:
//   mbedtls_cipher_init / mbedtls_cipher_setup / mbedtls_cipher_crypt | generic cipher plumbing
//   MBEDTLS_BLOWFISH_BLOCKSIZE / MBEDTLS_BLOWFISH_ENCRYPT | constants alone

#include <mbedtls/blowfish.h>
#include <mbedtls/cipher.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

int ecb_block(const unsigned char key[16], const unsigned char in[8], unsigned char out[8])
{
    mbedtls_blowfish_context ctx;
    mbedtls_blowfish_init(&ctx);
    int rc = mbedtls_blowfish_setkey(&ctx, key, 128);
    if (rc == 0) {
        rc = mbedtls_blowfish_crypt_ecb(&ctx, MBEDTLS_BLOWFISH_ENCRYPT, in, out);
    }
    mbedtls_blowfish_free(&ctx);
    return rc;
}

int cbc_buffer(const unsigned char key[56], unsigned char iv[MBEDTLS_BLOWFISH_BLOCKSIZE], const unsigned char *in,
               unsigned char *out, size_t len)
{
    mbedtls_blowfish_context ctx;
    mbedtls_blowfish_init(&ctx);
    mbedtls_blowfish_setkey(&ctx, key, 448);
    int rc = mbedtls_blowfish_crypt_cbc(&ctx, MBEDTLS_BLOWFISH_DECRYPT, len, iv, in, out);
    mbedtls_blowfish_free(&ctx);
    return rc;
}

int cfb64_stream(mbedtls_blowfish_context *ctx, unsigned char iv[8], const unsigned char *in, unsigned char *out,
                 size_t len)
{
    size_t iv_off = 0;
    return mbedtls_blowfish_crypt_cfb64(ctx, MBEDTLS_BLOWFISH_ENCRYPT, len, &iv_off, iv, in, out);
}

int ctr_stream(mbedtls_blowfish_context *ctx, unsigned char nonce[8], const unsigned char *in, unsigned char *out,
               size_t len)
{
    size_t nc_off = 0;
    unsigned char stream_block[MBEDTLS_BLOWFISH_BLOCKSIZE] = {};
    return mbedtls_blowfish_crypt_ctr(ctx, len, &nc_off, nonce, stream_block, in, out);
}

const mbedtls_cipher_info_t *generic_by_type()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_BLOWFISH_CBC);
}

const mbedtls_cipher_info_t *generic_by_string()
{
    return mbedtls_cipher_info_from_string("BLOWFISH-CTR");
}

const mbedtls_cipher_info_t *generic_by_values()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_BLOWFISH, 128, MBEDTLS_MODE_CFB);
}

int generic_ecb_setup(const unsigned char key[32], const unsigned char in[8], unsigned char out[8])
{
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_BLOWFISH_ECB));
    mbedtls_cipher_setkey(&ctx, key, 256, MBEDTLS_ENCRYPT);
    size_t olen = 0;
    int rc = mbedtls_cipher_crypt(&ctx, nullptr, 0, in, 8, out, &olen);
    mbedtls_cipher_free(&ctx);
    return rc;
}

struct BlowfishCtxDeleter {
    void operator()(mbedtls_blowfish_context *ctx) const
    {
        mbedtls_blowfish_free(ctx);
        delete ctx;
    }
};

using BlowfishCtx = std::unique_ptr<mbedtls_blowfish_context, BlowfishCtxDeleter>;

BlowfishCtx make_blowfish(const std::vector<unsigned char> &key)
{
    BlowfishCtx ctx(new mbedtls_blowfish_context);
    mbedtls_blowfish_init(ctx.get());
    mbedtls_blowfish_setkey(ctx.get(), key.data(), static_cast<unsigned int>(key.size() * 8));
    return ctx;
}

struct CipherChoice {
    const char *label;
    mbedtls_cipher_type_t type;
};

static const CipherChoice cipher_table[] = {
    {"legacy-stream", MBEDTLS_CIPHER_BLOWFISH_CFB64},
};

const mbedtls_cipher_info_t *lookup_choice(std::size_t i)
{
    return mbedtls_cipher_info_from_type(cipher_table[i].type);
}
