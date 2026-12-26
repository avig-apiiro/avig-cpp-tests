// BoringSSL keeps Blowfish only in libdecrepit: EVP_bf_ecb / EVP_bf_cbc / EVP_bf_cfb (a real function, not a macro;
// no EVP_bf_cfb64 and no EVP_bf_ofb) declared in openssl/cipher.h, and the low-level openssl/blowfish.h. BoringSSL's
// EVP_get_cipherbyname does not know any "bf" name and there is no EVP_CIPHER_fetch.
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | decrepit_cbc                 | EVP_bf_cbc                            | Mode=CBC
//   Blowfish | decrepit_ecb                 | EVP_bf_ecb                            | Mode=ECB
//   Blowfish | decrepit_cfb                 | EVP_bf_cfb                            | Mode=CFB
//   Blowfish | lowlevel_cbc                 | BF_set_key                            | KeyLength=128 (len arg 16)
//   Blowfish | lowlevel_cbc                 | BF_cbc_encrypt                        | Mode=CBC
// Expected NOT detected:
//   bssl::ScopedEVP_CIPHER_CTX            | generic context wrapper

#include <openssl/blowfish.h>
#include <openssl/cipher.h>

#include <cstdint>
#include <vector>

namespace {

int init(const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *iv)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = EVP_EncryptInit_ex(ctx, cipher, nullptr, key, iv);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

}

int decrepit_cbc(const uint8_t key[16], const uint8_t iv[8])
{
    return init(EVP_bf_cbc(), key, iv);
}

int decrepit_ecb(const uint8_t key[16])
{
    return init(EVP_bf_ecb(), key, nullptr);
}

int decrepit_cfb(const uint8_t key[16], const uint8_t iv[8])
{
    return init(EVP_bf_cfb(), key, iv);
}

std::vector<uint8_t> lowlevel_cbc(const uint8_t key[16], uint8_t iv[8], const std::vector<uint8_t> &padded)
{
    BF_KEY ks;
    BF_set_key(&ks, 16, key);
    std::vector<uint8_t> out(padded.size());
    BF_cbc_encrypt(padded.data(), out.data(), padded.size(), &ks, iv, BF_ENCRYPT);
    return out;
}
