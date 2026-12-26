// OpenSSL 3.x by name (EVP_CIPHER_fetch), plus by-name / by-NID lookups that also exist in 1.1.x, and PBE NIDs.
// Names are case-insensitive in 3.x (namemap). In 1.1.x EVP_get_cipherbyname is case-sensitive, but both the upper
// short name ("DES-EDE3-CBC") and the lower long name ("des-ede3-cbc") plus "DES3"/"des3" are registered.
// Expected EncryptionAlgorithm usages:
//   DESede | fetch_cbc                | EVP_CIPHER_fetch(..., "DES-EDE3-CBC", ...)              | KeyLength=168 Mode=CBC
//   DESede | fetch_cbc_lower          | EVP_CIPHER_fetch(..., "des-ede3-cbc", ...)              | KeyLength=168 Mode=CBC
//   DESede | fetch_des3_alias         | EVP_CIPHER_fetch(..., "DES3", ...)                      | KeyLength=168 Mode=CBC
//   DESede | fetch_ecb_3key           | EVP_CIPHER_fetch(..., "DES-EDE3", ...)                  | KeyLength=168 Mode=ECB
//   DESede | fetch_ecb_3key_explicit  | EVP_CIPHER_fetch(..., "DES-EDE3-ECB", ...)              | KeyLength=168 Mode=ECB
//   DESede | fetch_cbc_2key           | EVP_CIPHER_fetch(..., "DES-EDE-CBC", ...)               | KeyLength=112 Mode=CBC
//   DESede | fetch_ecb_2key           | EVP_CIPHER_fetch(..., "DES-EDE", ...)                   | KeyLength=112 Mode=ECB
//   DESede | fetch_cfb8               | EVP_CIPHER_fetch(..., "DES-EDE3-CFB8", ...)             | KeyLength=168 Mode=CFB8
//   DESede | fetch_ofb_2key           | EVP_CIPHER_fetch(..., "des-ede-ofb", ...)               | KeyLength=112 Mode=OFB
//   DESede | fetch_wrap               | EVP_CIPHER_fetch(..., "DES3-WRAP", ...)                 | KeyLength=168 Mode=Wrap
//   DESede | fetch_wrap_smime_name    | EVP_CIPHER_fetch(..., "id-smime-alg-CMS3DESwrap", ...)  | KeyLength=168 Mode=Wrap
//   DESede | fetch_by_oid             | EVP_CIPHER_fetch(..., "1.2.840.113549.3.7", ...)        | KeyLength=168 Mode=CBC
//   DESede | fetch_into_unique_ptr    | EVP_CIPHER_fetch(..., "DES-EDE3-CBC", ...)              | KeyLength=168 Mode=CBC
//   DESede | fetch_from_constant      | EVP_CIPHER_fetch(..., kLegacyCipherName, ...) (stretch: constant propagation) | KeyLength=168 Mode=CBC
//   DESede | get_by_name              | EVP_get_cipherbyname("des3")                            | KeyLength=168 Mode=CBC
//   DESede | get_by_short_name_macro  | EVP_get_cipherbyname(SN_des_ede3_cbc)                   | KeyLength=168 Mode=CBC
//   DESede | get_by_long_name_macro   | EVP_get_cipherbyname(LN_des_ede_cbc)                    | KeyLength=112 Mode=CBC
//   DESede | get_by_nid               | EVP_get_cipherbynid(NID_des_ede3_cbc)                   | KeyLength=168 Mode=CBC
//   DESede | get_by_nid_2key_ecb      | EVP_get_cipherbynid(NID_des_ede_ecb)                    | KeyLength=112 Mode=ECB
//   DESede | pkcs12_legacy            | PKCS12_create(..., NID_pbe_WithSHA1And3_Key_TripleDES_CBC, ...) (twice: key and cert PBE) | KeyLength=168 Mode=CBC
//   DESede | pkcs8_encrypt_2key       | PKCS8_encrypt(NID_pbe_WithSHA1And2_Key_TripleDES_CBC, ...) | KeyLength=112 Mode=CBC
//   DESede | cmac_3des                | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "DES-EDE3-CBC", 0) for EVP_MAC "CMAC" (stretch: string inside OSSL_PARAM) | KeyLength=168 CryptoFunction=mac
// Expected NOT detected:
//   EVP_CIPHER_free / EVP_CIPHER_CTX_new / EVP_EncryptInit_ex2 | generic plumbing
//   EVP_MAC_fetch(..., "CMAC", ...)                           | CMAC itself is algorithm-agnostic; the 3DES part is the cipher param

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <memory>

namespace {

struct CipherDeleter
{
    void operator()(EVP_CIPHER *cipher) const { EVP_CIPHER_free(cipher); }
};
using FetchedCipher = std::unique_ptr<EVP_CIPHER, CipherDeleter>;

constexpr const char *kLegacyCipherName = "DES-EDE3-CBC";

} // namespace

EVP_CIPHER *fetch_cbc(OSSL_LIB_CTX *libctx)
{
    return EVP_CIPHER_fetch(libctx, "DES-EDE3-CBC", nullptr);
}

EVP_CIPHER *fetch_cbc_lower(OSSL_LIB_CTX *libctx)
{
    return EVP_CIPHER_fetch(libctx, "des-ede3-cbc", nullptr);
}

EVP_CIPHER *fetch_des3_alias()
{
    return EVP_CIPHER_fetch(nullptr, "DES3", nullptr);
}

EVP_CIPHER *fetch_ecb_3key()
{
    return EVP_CIPHER_fetch(nullptr, "DES-EDE3", nullptr);
}

EVP_CIPHER *fetch_ecb_3key_explicit()
{
    return EVP_CIPHER_fetch(nullptr, "DES-EDE3-ECB", "provider=default");
}

EVP_CIPHER *fetch_cbc_2key()
{
    return EVP_CIPHER_fetch(nullptr, "DES-EDE-CBC", nullptr);
}

EVP_CIPHER *fetch_ecb_2key()
{
    return EVP_CIPHER_fetch(nullptr, "DES-EDE", nullptr);
}

EVP_CIPHER *fetch_cfb8()
{
    return EVP_CIPHER_fetch(nullptr, "DES-EDE3-CFB8", nullptr);
}

EVP_CIPHER *fetch_ofb_2key()
{
    return EVP_CIPHER_fetch(nullptr, "des-ede-ofb", nullptr);
}

EVP_CIPHER *fetch_wrap()
{
    return EVP_CIPHER_fetch(nullptr, "DES3-WRAP", nullptr);
}

EVP_CIPHER *fetch_wrap_smime_name()
{
    return EVP_CIPHER_fetch(nullptr, "id-smime-alg-CMS3DESwrap", nullptr);
}

EVP_CIPHER *fetch_by_oid()
{
    return EVP_CIPHER_fetch(nullptr, "1.2.840.113549.3.7", nullptr);
}

int fetch_into_unique_ptr(const unsigned char key[24], const unsigned char iv[8])
{
    FetchedCipher cipher(EVP_CIPHER_fetch(nullptr, "DES-EDE3-CBC", nullptr));
    if (!cipher) {
        return 0;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = EVP_EncryptInit_ex2(ctx, cipher.get(), key, iv, nullptr);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

FetchedCipher fetch_from_constant()
{
    return FetchedCipher(EVP_CIPHER_fetch(nullptr, kLegacyCipherName, nullptr));
}

const EVP_CIPHER *get_by_name()
{
    return EVP_get_cipherbyname("des3");
}

const EVP_CIPHER *get_by_short_name_macro()
{
    return EVP_get_cipherbyname(SN_des_ede3_cbc);
}

const EVP_CIPHER *get_by_long_name_macro()
{
    return EVP_get_cipherbyname(LN_des_ede_cbc);
}

const EVP_CIPHER *get_by_nid()
{
    return EVP_get_cipherbynid(NID_des_ede3_cbc);
}

const EVP_CIPHER *get_by_nid_2key_ecb()
{
    return EVP_get_cipherbynid(NID_des_ede_ecb);
}

PKCS12 *pkcs12_legacy(const char *pass, EVP_PKEY *pkey, X509 *cert)
{
    return PKCS12_create(pass, "legacy", pkey, cert, nullptr,
                         NID_pbe_WithSHA1And3_Key_TripleDES_CBC, NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
                         PKCS12_DEFAULT_ITER, 1, 0);
}

X509_SIG *pkcs8_encrypt_2key(PKCS8_PRIV_KEY_INFO *p8, const char *pass)
{
    unsigned char salt[8] = {};
    return PKCS8_encrypt(NID_pbe_WithSHA1And2_Key_TripleDES_CBC, nullptr, pass, -1, salt, sizeof(salt),
                         PKCS12_DEFAULT_ITER, p8);
}

int cmac_3des(const unsigned char key[24], const unsigned char *msg, size_t len, unsigned char out[8])
{
    EVP_MAC *mac = EVP_MAC_fetch(nullptr, "CMAC", nullptr);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, const_cast<char *>("DES-EDE3-CBC"), 0),
        OSSL_PARAM_construct_end(),
    };
    size_t out_len = 0;
    int ok = EVP_MAC_init(ctx, key, 24, params) && EVP_MAC_update(ctx, msg, len) && EVP_MAC_final(ctx, out, &out_len, 8);
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ok;
}
