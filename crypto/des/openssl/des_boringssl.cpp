// BoringSSL variant (Chromium, Android, gRPC vendored builds). EVP getters live in openssl/cipher.h; only ECB and
// CBC single-DES exist (no CFB/OFB/DESX, no EVP_CIPHER_fetch). EVP_get_cipherbyname is case-insensitive and knows
// "des-cbc" and "des-ecb" for single DES.
//
// Expected EncryptionAlgorithm usages:
//   DES | boring_cbc_getter            | EVP_des_cbc                          | KeyLength=56 Mode=CBC
//   DES | boring_ecb_getter            | EVP_des_ecb                          | KeyLength=56 Mode=ECB
//   DES | boring_by_name               | EVP_get_cipherbyname("des-cbc")      | KeyLength=56 Mode=CBC
//   DES | boring_by_nid                | EVP_get_cipherbynid(NID_des_ecb)     | KeyLength=56 Mode=ECB
//   DES | boring_lowlevel              | DES_ecb_encrypt                      | KeyLength=56 Mode=ECB
//   DES | boring_lowlevel              | DES_ncbc_encrypt                     | KeyLength=56 Mode=CBC
// Expected NOT detected:
//   DES_set_key / DES_set_odd_parity  | key setup shared with 3DES
//   EVP_des_ede3_cbc / EVP_get_cipherbyname("3des") | 3DES (DESede label)

#include <openssl/cipher.h>
#include <openssl/des.h>
#include <openssl/nid.h>

const EVP_CIPHER *boring_cbc_getter()
{
    return EVP_des_cbc();
}

const EVP_CIPHER *boring_ecb_getter()
{
    return EVP_des_ecb();
}

const EVP_CIPHER *boring_by_name()
{
    return EVP_get_cipherbyname("des-cbc");
}

const EVP_CIPHER *boring_by_nid()
{
    return EVP_get_cipherbynid(NID_des_ecb);
}

const EVP_CIPHER *boring_triple_des()
{
    EVP_get_cipherbyname("3des");
    return EVP_des_ede3_cbc();
}

void boring_lowlevel(const DES_cblock *key, const uint8_t *in, uint8_t *out, size_t len, DES_cblock *iv)
{
    DES_key_schedule ks;
    DES_set_key(key, &ks);
    DES_ncbc_encrypt(in, out, len, &ks, iv, DES_ENCRYPT);
    DES_cblock block_in = {0};
    DES_cblock block_out;
    DES_ecb_encrypt(&block_in, &block_out, &ks, DES_ENCRYPT);
}
