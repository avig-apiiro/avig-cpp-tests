// Expected EncryptionAlgorithm usages:
//   DES | encrypt_cbc_with_getter      | EVP_des_cbc                                     | KeyLength=56 Mode=CBC
//   DES | decrypt_ecb_with_getter      | EVP_des_ecb                                     | KeyLength=56 Mode=ECB
//   DES | cfb_getters                  | EVP_des_cfb64                                   | KeyLength=56 Mode=CFB
//   DES | cfb_getters                  | EVP_des_cfb (macro alias of EVP_des_cfb64)      | KeyLength=56 Mode=CFB
//   DES | cfb_getters                  | EVP_des_cfb1                                    | KeyLength=56 Mode=CFB1
//   DES | cfb_getters                  | EVP_des_cfb8                                    | KeyLength=56 Mode=CFB8
//   DES | ofb_getter                   | EVP_des_ofb                                     | KeyLength=56 Mode=OFB
//   DES | desx_getter                  | EVP_desx_cbc                                    | Variant=DESX Mode=CBC
//   DES | fetch_by_name                | EVP_CIPHER_fetch(..., "DES-CBC", ...)           | KeyLength=56 Mode=CBC
//   DES | fetch_by_alias_lower         | EVP_CIPHER_fetch(..., "des", ...)               | KeyLength=56 Mode=CBC (alias)
//   DES | fetch_ecb_into_unique_ptr    | EVP_CIPHER_fetch(..., "DES-ECB", ...)           | KeyLength=56 Mode=ECB
//   DES | fetch_desx                   | EVP_CIPHER_fetch(..., "DESX-CBC", ...)          | Variant=DESX Mode=CBC
//   DES | fetch_by_oid                 | EVP_CIPHER_fetch(..., "1.3.14.3.2.7", ...)      | KeyLength=56 Mode=CBC
//   DES | get_by_name                  | EVP_get_cipherbyname("des-ofb")                 | KeyLength=56 Mode=OFB
//   DES | get_by_short_name_macro      | EVP_get_cipherbyname(SN_des_cfb64)              | KeyLength=56 Mode=CFB
//   DES | get_by_nid                   | EVP_get_cipherbynid(NID_des_ecb)                | KeyLength=56 Mode=ECB
//   DES | function_pointer_getter      | EVP_des_cbc (address taken, no call)            | KeyLength=56 Mode=CBC
//   DES | LegacyDesCipher ctor         | EVP_des_cbc (member initializer)                | KeyLength=56 Mode=CBC
//   DES | default_legacy_cipher        | EVP_des_ecb (via #define; stretch: needs macro expansion) | KeyLength=56 Mode=ECB
//   DES | write_key_encrypted_with_des | EVP_des_cbc (argument of PEM_write_bio_PrivateKey) | KeyLength=56 Mode=CBC
//   DES | pkcs8_pbe_md5_des            | NID_pbeWithMD5AndDES_CBC                        | KeyLength=56 Mode=CBC (PBES1)
// Expected NOT detected:
//   OSSL_PROVIDER_load(nullptr, "legacy") | needed for DES in OpenSSL 3 but algorithm-agnostic
//   EVP_CIPHER_CTX_new / EVP_EncryptUpdate | generic EVP plumbing

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>

#include <memory>
#include <vector>

#define kDefaultLegacyCipher EVP_des_ecb

namespace {

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;
using CipherGetter = const EVP_CIPHER *(*)();

std::vector<unsigned char> run_cipher(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv,
                                      const std::vector<unsigned char> &in, int enc)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(in.size() + 8);
    int len = 0;
    int total = 0;
    EVP_CipherInit_ex2(ctx.get(), cipher, key, iv, enc, nullptr);
    EVP_CipherUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size()));
    total = len;
    EVP_CipherFinal_ex(ctx.get(), out.data() + total, &len);
    out.resize(total + len);
    return out;
}

} // namespace

void load_legacy_provider()
{
    OSSL_PROVIDER_load(nullptr, "legacy");
    OSSL_PROVIDER_load(nullptr, "default");
}

std::vector<unsigned char> encrypt_cbc_with_getter(const unsigned char key[8], const unsigned char iv[8],
                                                   const std::vector<unsigned char> &plain)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(plain.size() + 8);
    int len = 0;
    int total = 0;
    EVP_EncryptInit_ex(ctx.get(), EVP_des_cbc(), nullptr, key, iv);
    EVP_EncryptUpdate(ctx.get(), out.data(), &len, plain.data(), static_cast<int>(plain.size()));
    total = len;
    EVP_EncryptFinal_ex(ctx.get(), out.data() + total, &len);
    out.resize(total + len);
    return out;
}

std::vector<unsigned char> decrypt_ecb_with_getter(const unsigned char key[8], const std::vector<unsigned char> &cipher)
{
    auto ctx = CipherCtxPtr(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(cipher.size() + 8);
    int len = 0;
    EVP_DecryptInit_ex(ctx.get(), EVP_des_ecb(), nullptr, key, nullptr);
    EVP_CIPHER_CTX_set_padding(ctx.get(), 0);
    EVP_DecryptUpdate(ctx.get(), out.data(), &len, cipher.data(), static_cast<int>(cipher.size()));
    out.resize(len);
    return out;
}

void cfb_getters(const unsigned char key[8], const unsigned char iv[8], const std::vector<unsigned char> &in)
{
    run_cipher(EVP_des_cfb64(), key, iv, in, 1);
    run_cipher(EVP_des_cfb(), key, iv, in, 1);
    run_cipher(EVP_des_cfb1(), key, iv, in, 1);
    run_cipher(EVP_des_cfb8(), key, iv, in, 1);
}

std::vector<unsigned char> ofb_getter(const unsigned char key[8], const unsigned char iv[8],
                                      const std::vector<unsigned char> &in)
{
    const EVP_CIPHER *cipher = EVP_des_ofb();
    return run_cipher(cipher, key, iv, in, 1);
}

std::vector<unsigned char> desx_getter(const unsigned char key[24], const unsigned char iv[8],
                                       const std::vector<unsigned char> &in)
{
    return run_cipher(EVP_desx_cbc(), key, iv, in, 1);
}

std::vector<unsigned char> fetch_by_name(const unsigned char key[8], const unsigned char iv[8],
                                         const std::vector<unsigned char> &in)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(nullptr, "DES-CBC", "provider=legacy");
    auto out = run_cipher(cipher, key, iv, in, 1);
    EVP_CIPHER_free(cipher);
    return out;
}

std::vector<unsigned char> fetch_by_alias_lower(const unsigned char key[8], const unsigned char iv[8],
                                                const std::vector<unsigned char> &in)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(nullptr, "des", nullptr);
    auto out = run_cipher(cipher, key, iv, in, 0);
    EVP_CIPHER_free(cipher);
    return out;
}

std::vector<unsigned char> fetch_ecb_into_unique_ptr(const unsigned char key[8], const std::vector<unsigned char> &in)
{
    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, "DES-ECB", nullptr), EVP_CIPHER_free);
    return run_cipher(cipher.get(), key, nullptr, in, 1);
}

std::vector<unsigned char> fetch_desx(const unsigned char key[24], const unsigned char iv[8],
                                      const std::vector<unsigned char> &in)
{
    auto cipher = CipherPtr(EVP_CIPHER_fetch(nullptr, "DESX-CBC", nullptr), EVP_CIPHER_free);
    return run_cipher(cipher.get(), key, iv, in, 1);
}

std::vector<unsigned char> fetch_by_oid(const unsigned char key[8], const unsigned char iv[8],
                                        const std::vector<unsigned char> &in)
{
    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, "1.3.14.3.2.7", nullptr), EVP_CIPHER_free);
    return run_cipher(cipher.get(), key, iv, in, 1);
}

std::vector<unsigned char> get_by_name(const unsigned char key[8], const unsigned char iv[8],
                                       const std::vector<unsigned char> &in)
{
    const EVP_CIPHER *cipher = EVP_get_cipherbyname("des-ofb");
    return run_cipher(cipher, key, iv, in, 1);
}

std::vector<unsigned char> get_by_short_name_macro(const unsigned char key[8], const unsigned char iv[8],
                                                   const std::vector<unsigned char> &in)
{
    return run_cipher(EVP_get_cipherbyname(SN_des_cfb64), key, iv, in, 1);
}

std::vector<unsigned char> get_by_nid(const unsigned char key[8], const std::vector<unsigned char> &in)
{
    return run_cipher(EVP_get_cipherbynid(NID_des_ecb), key, nullptr, in, 1);
}

std::vector<unsigned char> function_pointer_getter(const unsigned char key[8], const unsigned char iv[8],
                                                   const std::vector<unsigned char> &in)
{
    CipherGetter getter = &EVP_des_cbc;
    return run_cipher(getter(), key, iv, in, 1);
}

class LegacyDesCipher
{
public:
    LegacyDesCipher() : cipher_(EVP_des_cbc())
    {
    }

    std::vector<unsigned char> encrypt(const unsigned char key[8], const unsigned char iv[8],
                                       const std::vector<unsigned char> &in) const
    {
        return run_cipher(cipher_, key, iv, in, 1);
    }

private:
    const EVP_CIPHER *cipher_;
};

std::vector<unsigned char> default_legacy_cipher(const unsigned char key[8], const std::vector<unsigned char> &in)
{
    return run_cipher(kDefaultLegacyCipher(), key, nullptr, in, 1);
}

int write_key_encrypted_with_des(BIO *out, EVP_PKEY *pkey, unsigned char *pass, int pass_len)
{
    return PEM_write_bio_PrivateKey(out, pkey, EVP_des_cbc(), pass, pass_len, nullptr, nullptr);
}

X509_SIG *pkcs8_pbe_md5_des(PKCS8_PRIV_KEY_INFO *p8, const char *pass)
{
    return PKCS8_encrypt(NID_pbeWithMD5AndDES_CBC, nullptr, pass, -1, nullptr, 0, 2048, p8);
}
