// Mbed TLS 2.x / 3.x <mbedtls/des.h> (requires MBEDTLS_DES_C; enabled in the default 3.6 config).
// DES and 3DES (including the legacy des.h API and PSA_KEY_TYPE_DES) were REMOVED in Mbed TLS 4.0 / TF-PSA-Crypto 1.0.
// Every mbedtls_des3_* symbol names 3DES. Keying option is in the setkey name (set2key = 112, set3key = 168),
// the mode in the crypt function name (crypt_ecb / crypt_cbc). There is no CFB/OFB/CTR for 3DES in this API.
// Expected EncryptionAlgorithm usages:
//   DESede | encrypt_cbc_3key            | mbedtls_des3_init                | (no properties)
//   DESede | encrypt_cbc_3key            | mbedtls_des3_set3key_enc         | KeyLength=168
//   DESede | encrypt_cbc_3key            | mbedtls_des3_crypt_cbc           | Mode=CBC
//   DESede | decrypt_ecb_2key            | mbedtls_des3_set2key_dec         | KeyLength=112
//   DESede | decrypt_ecb_2key            | mbedtls_des3_crypt_ecb           | Mode=ECB
//   DESede | encrypt_ecb_2key_block      | mbedtls_des3_set2key_enc         | KeyLength=112
//   DESede | encrypt_ecb_2key_block      | mbedtls_des3_crypt_ecb           | Mode=ECB
//   DESede | TripleDesCbc::TripleDesCbc  | mbedtls_des3_init, mbedtls_des3_set3key_dec | KeyLength=168
//   DESede | TripleDesCbc::decrypt       | mbedtls_des3_crypt_cbc           | Mode=CBC
//   DESede | make_context                | std::unique_ptr<mbedtls_des3_context, ...> + mbedtls_des3_init | (no properties)
// Expected NOT detected:
//   mbedtls_des3_free                       | cleanup only (acceptable either way; it does name 3DES)
//   mbedtls_des_key_set_parity / mbedtls_des_key_check_weak | single-DES key helpers, shared with 3DES keys
//   MBEDTLS_DES_ENCRYPT / MBEDTLS_DES_DECRYPT                | direction constants shared with single DES

#include <mbedtls/des.h>

#include <cstddef>
#include <memory>

int encrypt_cbc_3key(const unsigned char key[24], unsigned char iv[8], const unsigned char *in, unsigned char *out,
                     size_t len)
{
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    int rc = mbedtls_des3_set3key_enc(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_des3_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, len, iv, in, out);
    }
    mbedtls_des3_free(&ctx);
    return rc;
}

int decrypt_ecb_2key(const unsigned char key[16], const unsigned char in[8], unsigned char out[8])
{
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    int rc = mbedtls_des3_set2key_dec(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_des3_crypt_ecb(&ctx, in, out);
    }
    mbedtls_des3_free(&ctx);
    return rc;
}

int encrypt_ecb_2key_block(unsigned char key[16], const unsigned char in[8], unsigned char out[8])
{
    mbedtls_des_key_set_parity(key);
    mbedtls_des_key_set_parity(key + 8);
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    mbedtls_des3_set2key_enc(&ctx, key);
    int rc = mbedtls_des3_crypt_ecb(&ctx, in, out);
    mbedtls_des3_free(&ctx);
    return rc;
}

class TripleDesCbc
{
public:
    explicit TripleDesCbc(const unsigned char key[24])
    {
        mbedtls_des3_init(&ctx_);
        mbedtls_des3_set3key_dec(&ctx_, key);
    }

    ~TripleDesCbc() { mbedtls_des3_free(&ctx_); }

    TripleDesCbc(const TripleDesCbc &) = delete;
    TripleDesCbc &operator=(const TripleDesCbc &) = delete;

    int decrypt(unsigned char iv[8], const unsigned char *in, unsigned char *out, size_t len)
    {
        return mbedtls_des3_crypt_cbc(&ctx_, MBEDTLS_DES_DECRYPT, len, iv, in, out);
    }

private:
    mbedtls_des3_context ctx_;
};

struct Des3Free
{
    void operator()(mbedtls_des3_context *ctx) const
    {
        mbedtls_des3_free(ctx);
        delete ctx;
    }
};

std::unique_ptr<mbedtls_des3_context, Des3Free> make_context()
{
    std::unique_ptr<mbedtls_des3_context, Des3Free> ctx(new mbedtls_des3_context);
    mbedtls_des3_init(ctx.get());
    return ctx;
}
