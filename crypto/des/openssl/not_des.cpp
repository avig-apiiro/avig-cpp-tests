// Expected EncryptionAlgorithm usages:
//   (none for DES)
// Expected NOT detected:
//   EVP_des_ede / EVP_des_ede_cbc / EVP_des_ede_ecb / EVP_des_ede_cfb64 / EVP_des_ede_ofb | 2-key 3DES (DESede label)
//   EVP_des_ede3 / EVP_des_ede3_cbc / EVP_des_ede3_ecb / EVP_des_ede3_cfb* / EVP_des_ede3_ofb | 3-key 3DES (DESede label)
//   EVP_des_ede3_wrap                      | 3DES key wrap (DESede label)
//   EVP_CIPHER_fetch "DES-EDE3-CBC" / "des3" / "DES-EDE" / "des-ede-cbc" | 3DES names: "DES" is a prefix, so an unanchored regex would misfire
//   EVP_get_cipherbynid(NID_des_ede3_cbc)  | 3DES
//   NID_pbe_WithSHA1And3_Key_TripleDES_CBC | PKCS#12 PBE with 3DES
//   DES_ecb3_encrypt / DES_ede3_cbc_encrypt / DES_ede2_cbc_encrypt / DES_ede3_cfb64_encrypt / DES_ede3_ofb64_encrypt | 3DES low-level
//   DES_encrypt3 / DES_decrypt3 / DES_encrypt2 | 3DES building blocks
//   DES_set_key_checked (used only for 3DES here) | key setup is shared with 3DES
//   DES_quad_cksum                         | Kerberos v4 quad checksum, does not run the DES cipher
//   EVP_CIPHER_get0_description            | "des" substring of "description"
//   des_encrypt (user function)            | user code, not an OpenSSL symbol
//   OPENSSL_NO_DES                         | feature macro, no usage

#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>

#include <memory>
#include <string>

namespace {

using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

}

const EVP_CIPHER *triple_des_getters(int which)
{
    switch (which) {
    case 0: {
        return EVP_des_ede();
    }
    case 1: {
        return EVP_des_ede_cbc();
    }
    case 2: {
        return EVP_des_ede_ecb();
    }
    case 3: {
        return EVP_des_ede_cfb64();
    }
    case 4: {
        return EVP_des_ede_ofb();
    }
    case 5: {
        return EVP_des_ede3();
    }
    case 6: {
        return EVP_des_ede3_cbc();
    }
    case 7: {
        return EVP_des_ede3_ecb();
    }
    case 8: {
        return EVP_des_ede3_cfb();
    }
    case 9: {
        return EVP_des_ede3_cfb1();
    }
    case 10: {
        return EVP_des_ede3_cfb8();
    }
    case 11: {
        return EVP_des_ede3_ofb();
    }
    default: {
        return EVP_des_ede3_wrap();
    }
    }
}

void triple_des_by_name()
{
    CipherPtr a(EVP_CIPHER_fetch(nullptr, "DES-EDE3-CBC", nullptr), EVP_CIPHER_free);
    CipherPtr b(EVP_CIPHER_fetch(nullptr, "des3", nullptr), EVP_CIPHER_free);
    CipherPtr c(EVP_CIPHER_fetch(nullptr, "DES-EDE", nullptr), EVP_CIPHER_free);
    const EVP_CIPHER *d = EVP_get_cipherbyname("des-ede-cbc");
    const EVP_CIPHER *e = EVP_get_cipherbynid(NID_des_ede3_cbc);
    (void)d;
    (void)e;
}

X509_SIG *pkcs8_pbe_3des(PKCS8_PRIV_KEY_INFO *p8, const char *pass)
{
    return PKCS8_encrypt(NID_pbe_WithSHA1And3_Key_TripleDES_CBC, nullptr, pass, -1, nullptr, 0, 2048, p8);
}

void triple_des_lowlevel(const_DES_cblock *k1, const_DES_cblock *k2, const_DES_cblock *k3, const unsigned char *in,
                         unsigned char *out, long len, DES_cblock *iv)
{
    DES_key_schedule ks1;
    DES_key_schedule ks2;
    DES_key_schedule ks3;
    DES_set_key_checked(k1, &ks1);
    DES_set_key_checked(k2, &ks2);
    DES_set_key_checked(k3, &ks3);
    DES_ede3_cbc_encrypt(in, out, len, &ks1, &ks2, &ks3, iv, DES_ENCRYPT);
    DES_ede2_cbc_encrypt(in, out, len, &ks1, &ks2, iv, DES_ENCRYPT);
    int num = 0;
    DES_ede3_cfb64_encrypt(in, out, len, &ks1, &ks2, &ks3, iv, &num, DES_ENCRYPT);
    DES_ede3_ofb64_encrypt(in, out, len, &ks1, &ks2, &ks3, iv, &num);
    DES_cblock block_in = {0};
    DES_cblock block_out;
    DES_ecb3_encrypt(&block_in, &block_out, &ks1, &ks2, &ks3, DES_ENCRYPT);
    DES_LONG data[2] = {0, 0};
    DES_encrypt3(data, &ks1, &ks2, &ks3);
    DES_decrypt3(data, &ks1, &ks2, &ks3);
    DES_encrypt2(data, &ks1, DES_ENCRYPT);
}

DES_LONG kerberos_quad_checksum(const unsigned char *in, long len, DES_cblock *seed)
{
    DES_cblock out[4];
    return DES_quad_cksum(in, out, len, 2, seed);
}

std::string cipher_description(const EVP_CIPHER *cipher)
{
    const char *description = EVP_CIPHER_get0_description(cipher);
    return description == nullptr ? std::string() : std::string(description);
}

namespace app {

int des_encrypt(const std::string &label)
{
    return static_cast<int>(label.size());
}

}

bool des_compiled_in()
{
#ifdef OPENSSL_NO_DES
    return false;
#else
    return app::des_encrypt("x") > 0;
#endif
}
