// BoringSSL keeps CAST5 only in libdecrepit: EVP_cast5_ecb / EVP_cast5_cbc declared in openssl/cipher.h (no cfb/ofb
// getters), and the low-level openssl/cast.h (CAST_set_key takes size_t; no CAST_ofb64_encrypt). BoringSSL's
// EVP_get_cipherbyname does not know any CAST name and there is no EVP_CIPHER_fetch.
//
// Expected EncryptionAlgorithm usages:
//   CAST | decrepit_cbc                 | EVP_cast5_cbc                         | Mode=CBC
//   CAST | decrepit_ecb                 | EVP_cast5_ecb                         | Mode=ECB
//   CAST | lowlevel_cbc                 | CAST_set_key                          | KeyLength=128 (len arg 16)
//   CAST | lowlevel_cbc                 | CAST_cbc_encrypt                      | Mode=CBC
//   CAST | lowlevel_cfb                 | CAST_cfb64_encrypt                    | Mode=CFB
// Expected NOT detected:
//   bssl::UniquePtr<EVP_CIPHER_CTX>       | generic context wrapper

#include <openssl/cast.h>
#include <openssl/cipher.h>

#include <cstdint>
#include <vector>

namespace {

int init(const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *iv)
{
    bssl::UniquePtr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());
    return EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key, iv);
}

}

int decrepit_cbc(const uint8_t key[16], const uint8_t iv[8])
{
    return init(EVP_cast5_cbc(), key, iv);
}

int decrepit_ecb(const uint8_t key[16])
{
    return init(EVP_cast5_ecb(), key, nullptr);
}

std::vector<uint8_t> lowlevel_cbc(const uint8_t key[16], uint8_t iv[8], const std::vector<uint8_t> &padded)
{
    CAST_KEY ks;
    CAST_set_key(&ks, 16, key);
    std::vector<uint8_t> out(padded.size());
    CAST_cbc_encrypt(padded.data(), out.data(), padded.size(), &ks, iv, CAST_ENCRYPT);
    return out;
}

void lowlevel_cfb(const CAST_KEY *ks, const uint8_t *in, uint8_t *out, size_t len, uint8_t iv[8])
{
    int num = 0;
    CAST_cfb64_encrypt(in, out, len, ks, iv, &num, CAST_ENCRYPT);
}
