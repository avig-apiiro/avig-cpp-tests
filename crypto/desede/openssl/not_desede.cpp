// False-positive traps for DESede in OpenSSL code. Single DES and DESX are separate algorithms (single DES is its
// own LIM label "DES"; researched in ../../des/).
// Expected EncryptionAlgorithm usages:
//   DES (not DESede) | single_des_evp        | EVP_des_cbc, EVP_des_ecb                | single DES - must not produce DESede
//   DES (not DESede) | single_des_by_name    | EVP_CIPHER_fetch(..., "DES", ...), "DES-CBC", "des-ecb" | single DES - "DES" alone is DES-CBC, NOT 3DES
//   DES (not DESede) | single_des_lowlevel   | DES_ecb_encrypt, DES_ncbc_encrypt       | single DES
// Expected NOT detected (as DESede):
//   EVP_desx_cbc / "DESX-CBC" / "DESX"                | DESX (DES-XEX), a different construction
//   DES_set_key_checked / DES_random_key / DES_set_odd_parity / DES_is_weak_key | key helpers shared by DES and 3DES
//   SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA:3DES")  | TLS cipher-suite configuration, handled by TLS detection
//   EVP_CIPHER_is_a(c, "DES-EDE3-CBC")                | name comparison, not a use
//   EVP_CIPHER_get_nid(c) == NID_des_ede3_cbc         | NID comparison, not a use
//   OBJ_nid2sn(NID_des_ede3_cbc)                      | name lookup, not a use
//   EVP_aes_128_cbc                                   | different algorithm
//   des_ede3_helper / triple_des_enabled              | user identifiers containing the substring

#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>

#include <cstring>

const EVP_CIPHER *single_des_evp(bool ecb)
{
    return ecb ? EVP_des_ecb() : EVP_des_cbc();
}

void single_des_by_name(const EVP_CIPHER **out)
{
    out[0] = EVP_CIPHER_fetch(nullptr, "DES", nullptr);
    out[1] = EVP_CIPHER_fetch(nullptr, "DES-CBC", nullptr);
    out[2] = EVP_get_cipherbyname("des-ecb");
}

void single_des_lowlevel(const unsigned char key[8], const_DES_cblock *in, DES_cblock *out, DES_cblock *iv)
{
    DES_cblock k;
    std::memcpy(k, key, 8);
    DES_key_schedule ks;
    DES_set_key_checked(&k, &ks);
    DES_ecb_encrypt(in, out, &ks, DES_ENCRYPT);
    unsigned char buf[8] = {};
    DES_ncbc_encrypt(buf, buf, sizeof(buf), &ks, iv, DES_ENCRYPT);
}

const EVP_CIPHER *desx()
{
    const EVP_CIPHER *by_getter = EVP_desx_cbc();
    const EVP_CIPHER *by_name = EVP_get_cipherbyname("DESX-CBC");
    return by_getter != nullptr ? by_getter : by_name;
}

void key_helpers(DES_cblock *key)
{
    DES_random_key(key);
    DES_set_odd_parity(key);
    (void)DES_is_weak_key(key);
}

void tls_config(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "DES-CBC3-SHA:3DES");
}

bool is_triple_des(const EVP_CIPHER *c)
{
    return EVP_CIPHER_is_a(c, "DES-EDE3-CBC") || EVP_CIPHER_get_nid(c) == NID_des_ede3_cbc;
}

const char *triple_des_short_name()
{
    return OBJ_nid2sn(NID_des_ede3_cbc);
}

const EVP_CIPHER *unrelated()
{
    return EVP_aes_128_cbc();
}

static bool triple_des_enabled = false;

int des_ede3_helper(int x)
{
    return triple_des_enabled ? x : -x;
}
