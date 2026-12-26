// Mbed TLS 3.6 LTS (and 2.16+/3.x). In Mbed TLS 4.x these headers are private (TF-PSA-Crypto); use psa_chachapoly.cpp.
//
// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | SealDirect          | mbedtls_chachapoly_setkey                         | KeyLength=256 NonceLength=96
//   ChaCha20-Poly1305 | SealDirect          | mbedtls_chachapoly_encrypt_and_tag                | KeyLength=256
//   ChaCha20-Poly1305 | OpenDirect          | mbedtls_chachapoly_auth_decrypt                   | KeyLength=256
//   ChaCha20-Poly1305 | StreamingSeal       | mbedtls_chachapoly_starts(_, _, MBEDTLS_CHACHAPOLY_ENCRYPT) | KeyLength=256
//   ChaCha20-Poly1305 | StreamingSeal       | mbedtls_chachapoly_update_aad / _update / _finish | KeyLength=256 (same context; one usage per function is enough)
//   ChaCha20-Poly1305 | ChaChaPolyContext   | mbedtls_chachapoly_init / mbedtls_chachapoly_context (RAII wrapper) | KeyLength=256
//   ChaCha20-Poly1305 | CipherByType        | mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20_POLY1305) | KeyLength=256
//   ChaCha20-Poly1305 | CipherByName        | mbedtls_cipher_info_from_string("CHACHA20-POLY1305") | KeyLength=256 (exact, case-sensitive)
//   ChaCha20-Poly1305 | CipherByValues      | mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_CHACHAPOLY) | KeyLength=256 (pair of id + mode)
// Expected NOT detected:
//   mbedtls_cipher_setup / mbedtls_cipher_auth_encrypt_ext | generic, the algorithm is chosen by the cipher_info argument
//   mbedtls_chachapoly_self_test                            | library self test, not application use

#include <mbedtls/chachapoly.h>
#include <mbedtls/cipher.h>

#include <cstddef>
#include <vector>

class ChaChaPolyContext {
   public:
      ChaChaPolyContext() { mbedtls_chachapoly_init(&ctx_); }
      ~ChaChaPolyContext() { mbedtls_chachapoly_free(&ctx_); }
      ChaChaPolyContext(const ChaChaPolyContext&) = delete;
      ChaChaPolyContext& operator=(const ChaChaPolyContext&) = delete;
      mbedtls_chachapoly_context* get() { return &ctx_; }

   private:
      mbedtls_chachapoly_context ctx_;
};

int SealDirect(const unsigned char key[32], const unsigned char nonce[12], const std::vector<unsigned char>& plain,
               std::vector<unsigned char>& out, unsigned char tag[16])
{
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    out.resize(plain.size());
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(&ctx, plain.size(), nonce, nullptr, 0, plain.data(), out.data(), tag);
    }
    mbedtls_chachapoly_free(&ctx);
    return rc;
}

int OpenDirect(const unsigned char key[32], const unsigned char nonce[12], const std::vector<unsigned char>& sealed,
               const unsigned char tag[16], std::vector<unsigned char>& out)
{
    ChaChaPolyContext ctx;
    out.resize(sealed.size());
    int rc = mbedtls_chachapoly_setkey(ctx.get(), key);
    if (rc != 0) {
        return rc;
    }
    return mbedtls_chachapoly_auth_decrypt(ctx.get(), sealed.size(), nonce, nullptr, 0, tag, sealed.data(), out.data());
}

int StreamingSeal(const unsigned char key[32], const unsigned char nonce[12], const std::vector<unsigned char>& aad,
                  const std::vector<unsigned char>& plain, std::vector<unsigned char>& out, unsigned char tag[16])
{
    ChaChaPolyContext ctx;
    out.resize(plain.size());
    if (mbedtls_chachapoly_setkey(ctx.get(), key) != 0) {
        return -1;
    }
    if (mbedtls_chachapoly_starts(ctx.get(), nonce, MBEDTLS_CHACHAPOLY_ENCRYPT) != 0) {
        return -1;
    }
    if (mbedtls_chachapoly_update_aad(ctx.get(), aad.data(), aad.size()) != 0) {
        return -1;
    }
    if (mbedtls_chachapoly_update(ctx.get(), plain.size(), plain.data(), out.data()) != 0) {
        return -1;
    }
    return mbedtls_chachapoly_finish(ctx.get(), tag);
}

int SealWithCipherInfo(const mbedtls_cipher_info_t* info, const unsigned char key[32], const unsigned char nonce[12],
                       const std::vector<unsigned char>& plain, std::vector<unsigned char>& out)
{
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    size_t outLen = 0;
    out.resize(plain.size() + 16);
    int rc = mbedtls_cipher_setup(&ctx, info);
    if (rc == 0) {
        rc = mbedtls_cipher_setkey(&ctx, key, 256, MBEDTLS_ENCRYPT);
    }
    if (rc == 0) {
        rc = mbedtls_cipher_auth_encrypt_ext(&ctx, nonce, 12, nullptr, 0, plain.data(), plain.size(), out.data(),
                                             out.size(), &outLen, 16);
    }
    mbedtls_cipher_free(&ctx);
    return rc;
}

const mbedtls_cipher_info_t* CipherByType()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20_POLY1305);
}

const mbedtls_cipher_info_t* CipherByName()
{
    return mbedtls_cipher_info_from_string("CHACHA20-POLY1305");
}

const mbedtls_cipher_info_t* CipherByValues()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_CHACHAPOLY);
}
