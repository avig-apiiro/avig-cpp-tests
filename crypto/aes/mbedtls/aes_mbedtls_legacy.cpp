// Mbed TLS 2.28 / 3.6 LTS legacy crypto API. Three shapes:
//  1. mbedtls_aes_* functions (<mbedtls/aes.h>): AES named by the function; key bits = runtime argument of *_setkey_*.
//  2. mbedtls_gcm_* / mbedtls_ccm_* / mbedtls_nist_kw_* (cipher-agnostic): AES named ONLY by the MBEDTLS_CIPHER_ID_AES argument
//     of *_setkey (could also be MBEDTLS_CIPHER_ID_ARIA / _CAMELLIA); key bits = keybits argument.
//  3. Generic mbedtls_cipher_* (<mbedtls/cipher.h>): AES named by an MBEDTLS_CIPHER_AES_<bits>_<MODE> enum passed to
//     mbedtls_cipher_info_from_type, or a case-sensitive "AES-<bits>-<MODE>" string passed to mbedtls_cipher_info_from_string.
// In Mbed TLS 4.x / TF-PSA-Crypto 1.x these headers moved to <mbedtls/private/...> and are not public; see aes_mbedtls_psa.cpp.
// Expected EncryptionAlgorithm usages:
//   AES | aes_ecb_block           | mbedtls_aes_setkey_enc                  | KeyLength=256 (keybits literal)
//   AES | aes_ecb_block           | mbedtls_aes_crypt_ecb                   | Mode=ECB
//   AES | aes_cbc                 | mbedtls_aes_setkey_dec                  | KeyLength=128
//   AES | aes_cbc                 | mbedtls_aes_crypt_cbc                   | Mode=CBC Padding=None
//   AES | aes_stream_modes        | mbedtls_aes_setkey_enc                  | KeyLength=192
//   AES | aes_stream_modes        | mbedtls_aes_crypt_cfb128                | Mode=CFB
//   AES | aes_stream_modes        | mbedtls_aes_crypt_cfb8                  | Mode=CFB8
//   AES | aes_stream_modes        | mbedtls_aes_crypt_ofb                   | Mode=OFB
//   AES | aes_stream_modes        | mbedtls_aes_crypt_ctr                   | Mode=CTR
//   AES | aes_xts                 | mbedtls_aes_xts_setkey_enc              | KeyLength=256 Mode=XTS (keybits 512 = 2 x AES-256)
//   AES | aes_xts                 | mbedtls_aes_crypt_xts                   | Mode=XTS
//   AES | gcm_seal                | mbedtls_gcm_setkey MBEDTLS_CIPHER_ID_AES | KeyLength=256 Mode=GCM
//   AES | ccm_seal                | mbedtls_ccm_setkey MBEDTLS_CIPHER_ID_AES | KeyLength=128 Mode=CCM
//   AES | kw_wrap                 | mbedtls_nist_kw_setkey MBEDTLS_CIPHER_ID_AES | KeyLength=256 Mode=KW (MBEDTLS_KW_MODE_KW) / KWP
//   AES | generic_by_type         | mbedtls_cipher_info_from_type MBEDTLS_CIPHER_AES_256_GCM | KeyLength=256 Mode=GCM
//   AES | generic_by_string       | mbedtls_cipher_info_from_string "AES-128-CBC" | KeyLength=128 Mode=CBC (padding set separately)
//   AES | generic_by_values       | mbedtls_cipher_info_from_values MBEDTLS_CIPHER_ID_AES | KeyLength=192 Mode=CTR (MBEDTLS_MODE_CTR)
//   AES | cmac_tag                | mbedtls_cipher_info_from_type MBEDTLS_CIPHER_AES_128_ECB | KeyLength=128 CryptoFunction=MAC (AES-CMAC)
//   AES | cmac_prf                | mbedtls_aes_cmac_prf_128                | CryptoFunction=MAC (AES-CMAC-PRF-128, RFC 4615)
//   AES | AesCtx RAII             | mbedtls_aes_init                        | (context init; acceptable as AES signal, the setkey call carries KeyLength)
// Expected NOT detected:
//   mbedtls_gcm_init / mbedtls_gcm_crypt_and_tag / mbedtls_ccm_encrypt_and_tag / mbedtls_nist_kw_wrap | cipher-agnostic; AES is in the *_setkey argument
//   mbedtls_cipher_setup / mbedtls_cipher_setkey / mbedtls_cipher_crypt / mbedtls_cipher_set_padding_mode | generic
//   MBEDTLS_AES_ENCRYPT / MBEDTLS_AES_DECRYPT | direction constants (they name AES but carry no algorithm choice; matching them would duplicate)

#include <mbedtls/aes.h>
#include <mbedtls/ccm.h>
#include <mbedtls/cipher.h>
#include <mbedtls/cmac.h>
#include <mbedtls/gcm.h>
#include <mbedtls/nist_kw.h>

#include <array>
#include <cstddef>
#include <vector>

class AesCtx {
public:
    AesCtx() { mbedtls_aes_init(&ctx_); }
    ~AesCtx() { mbedtls_aes_free(&ctx_); }
    mbedtls_aes_context* get() { return &ctx_; }

private:
    mbedtls_aes_context ctx_;
};

void aes_ecb_block(const unsigned char key[32], const unsigned char in[16], unsigned char out[16])
{
    AesCtx aes;
    mbedtls_aes_setkey_enc(aes.get(), key, 256);
    mbedtls_aes_crypt_ecb(aes.get(), MBEDTLS_AES_ENCRYPT, in, out);
}

void aes_cbc(const unsigned char key[16], unsigned char iv[16], const unsigned char* in, unsigned char* out, size_t n)
{
    AesCtx aes;
    mbedtls_aes_setkey_dec(aes.get(), key, 128);
    mbedtls_aes_crypt_cbc(aes.get(), MBEDTLS_AES_DECRYPT, n, iv, in, out);
}

void aes_stream_modes(const unsigned char key[24], unsigned char iv[16], const unsigned char* in, unsigned char* out,
                      size_t n)
{
    AesCtx aes;
    mbedtls_aes_setkey_enc(aes.get(), key, 192);
    size_t off = 0;
    mbedtls_aes_crypt_cfb128(aes.get(), MBEDTLS_AES_ENCRYPT, n, &off, iv, in, out);
    mbedtls_aes_crypt_cfb8(aes.get(), MBEDTLS_AES_ENCRYPT, n, iv, in, out);
    off = 0;
    mbedtls_aes_crypt_ofb(aes.get(), n, &off, iv, in, out);
    unsigned char streamBlock[16] = {};
    off = 0;
    mbedtls_aes_crypt_ctr(aes.get(), n, &off, iv, streamBlock, in, out);
}

void aes_xts(const unsigned char key[64], const unsigned char dataUnit[16], const unsigned char* in, unsigned char* out,
             size_t n)
{
    mbedtls_aes_xts_context xts;
    mbedtls_aes_xts_init(&xts);
    mbedtls_aes_xts_setkey_enc(&xts, key, 512);
    mbedtls_aes_crypt_xts(&xts, MBEDTLS_AES_ENCRYPT, n, dataUnit, in, out);
    mbedtls_aes_xts_free(&xts);
}

int gcm_seal(const unsigned char key[32], const unsigned char iv[12], const unsigned char* pt, unsigned char* ct,
             size_t n, unsigned char tag[16])
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    int rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, n, iv, 12, nullptr, 0, pt, ct, 16, tag);
    mbedtls_gcm_free(&gcm);
    return rc;
}

int ccm_seal(const unsigned char key[16], const unsigned char nonce[13], const unsigned char* pt, unsigned char* ct,
             size_t n, unsigned char tag[8])
{
    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, key, 128);
    int rc = mbedtls_ccm_encrypt_and_tag(&ccm, n, nonce, 13, nullptr, 0, pt, ct, tag, 8);
    mbedtls_ccm_free(&ccm);
    return rc;
}

std::vector<unsigned char> kw_wrap(const unsigned char kek[32], const unsigned char* cek, size_t n, bool padded)
{
    mbedtls_nist_kw_context kw;
    mbedtls_nist_kw_init(&kw);
    mbedtls_nist_kw_setkey(&kw, MBEDTLS_CIPHER_ID_AES, kek, 256, 1);
    std::vector<unsigned char> out(n + 16);
    size_t outLen = 0;
    mbedtls_nist_kw_wrap(&kw, padded ? MBEDTLS_KW_MODE_KWP : MBEDTLS_KW_MODE_KW, cek, n, out.data(), &outLen,
                         out.size());
    mbedtls_nist_kw_free(&kw);
    out.resize(outLen);
    return out;
}

int generic_by_type(const unsigned char key[32], const unsigned char iv[12], const unsigned char* pt, size_t n,
                    std::vector<unsigned char>& out)
{
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_GCM));
    mbedtls_cipher_setkey(&ctx, key, 256, MBEDTLS_ENCRYPT);
    out.resize(n + 16);
    size_t olen = 0;
    int rc = mbedtls_cipher_auth_encrypt_ext(&ctx, iv, 12, nullptr, 0, pt, n, out.data(), out.size(), &olen, 16);
    mbedtls_cipher_free(&ctx);
    return rc;
}

int generic_by_string(const unsigned char key[16], const unsigned char iv[16], const unsigned char* pt, size_t n,
                      unsigned char* out, size_t* olen)
{
    const mbedtls_cipher_info_t* info = mbedtls_cipher_info_from_string("AES-128-CBC");
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    mbedtls_cipher_setup(&ctx, info);
    mbedtls_cipher_set_padding_mode(&ctx, MBEDTLS_PADDING_PKCS7);
    mbedtls_cipher_setkey(&ctx, key, 128, MBEDTLS_ENCRYPT);
    int rc = mbedtls_cipher_crypt(&ctx, iv, 16, pt, n, out, olen);
    mbedtls_cipher_free(&ctx);
    return rc;
}

const mbedtls_cipher_info_t* generic_by_values()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, 192, MBEDTLS_MODE_CTR);
}

int cmac_tag(const unsigned char key[16], const unsigned char* msg, size_t n, unsigned char tag[16])
{
    return mbedtls_cipher_cmac(mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB), key, 128, msg, n, tag);
}

int cmac_prf(const unsigned char* key, size_t keyLen, const unsigned char* msg, size_t n, unsigned char out[16])
{
    return mbedtls_aes_cmac_prf_128(key, keyLen, msg, n, out);
}
