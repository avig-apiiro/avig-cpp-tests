// OpenSSL EVP CAST5 / CAST-128 (openssl/evp.h). OpenSSL 3.x serves CAST5 only from the "legacy" provider; the
// EVP_cast5_* getters still exist in 3.x (not deprecated), the provider must be loaded for EVP_CipherInit_ex to succeed.
// OpenSSL has no CAST-256. CAST5 key is 5..16 bytes (40..128 bits), EVP default 16 bytes.
// This file is deliberately full of static_cast / reinterpret_cast: none of them may produce a CAST usage.
//
// Expected EncryptionAlgorithm usages:
//   CAST | encrypt_cbc_getter           | EVP_cast5_cbc                                     | Mode=CBC KeyLength=128 (EVP default)
//   CAST | decrypt_ecb_getter           | EVP_cast5_ecb                                     | Mode=ECB
//   CAST | cfb_getters                  | EVP_cast5_cfb64                                   | Mode=CFB
//   CAST | cfb_getters                  | EVP_cast5_cfb (macro alias of EVP_cast5_cfb64)    | Mode=CFB
//   CAST | ofb_getter                   | EVP_cast5_ofb                                     | Mode=OFB
//   CAST | cbc_with_40_bit_key          | EVP_cast5_cbc + EVP_CIPHER_CTX_set_key_length(ctx, 5) | Mode=CBC KeyLength=40 (runtime arg, bytes)
//   CAST | fetch_by_name                | EVP_CIPHER_fetch(..., "CAST5-CBC", ...)           | Mode=CBC
//   CAST | fetch_ecb_lowercase          | EVP_CIPHER_fetch(..., "cast5-ecb", ...)           | Mode=ECB
//   CAST | fetch_alias_cast             | EVP_CIPHER_fetch(..., "CAST", ...)                | Mode=CBC (alias of CAST5-CBC)
//   CAST | fetch_alias_cast_cbc         | EVP_CIPHER_fetch(..., "CAST-CBC", ...)            | Mode=CBC (alias of CAST5-CBC)
//   CAST | fetch_by_oid                 | EVP_CIPHER_fetch(..., "1.2.840.113533.7.66.10", ...) | Mode=CBC
//   CAST | fetch_into_unique_ptr        | EVP_CIPHER_fetch(..., "CAST5-OFB", ...)           | Mode=OFB
//   CAST | fetch_with_keylen_param      | EVP_CIPHER_fetch(..., "CAST5-CFB", ...) + OSSL_CIPHER_PARAM_KEYLEN 10 | Mode=CFB KeyLength=80
//   CAST | get_by_name                  | EVP_get_cipherbyname("cast")                      | Mode=CBC
//   CAST | get_by_name_legacy_alias     | EVP_get_cipherbyname("cast-cbc")                  | Mode=CBC
//   CAST | get_by_name_lowercase_mode   | EVP_get_cipherbyname("cast5-cfb")                 | Mode=CFB
//   CAST | get_by_short_name_macro      | EVP_get_cipherbyname(SN_cast5_ofb64)              | Mode=OFB
//   CAST | get_by_long_name_macro       | EVP_get_cipherbyname(LN_cast5_ecb)                | Mode=ECB
//   CAST | get_by_nid                   | EVP_get_cipherbynid(NID_cast5_cbc)                | Mode=CBC
//   CAST | get_by_obj                   | EVP_get_cipherbyobj(OBJ_nid2obj(NID_cast5_cfb64)) | Mode=CFB
//   CAST | function_pointer_getter      | EVP_cast5_cbc (address taken, no call)            | Mode=CBC
//   CAST | LegacyCast ctor              | EVP_cast5_ecb (member initializer, auto)          | Mode=ECB
//   CAST | default_legacy_cipher        | EVP_cast5_cbc (via #define; stretch: needs macro expansion) | Mode=CBC
//   CAST | write_key_encrypted_with_cast| EVP_cast5_cbc (argument of PEM_write_bio_PrivateKey) | Mode=CBC
//   CAST | cms_encrypt_with_cast        | EVP_cast5_cbc (argument of CMS_encrypt)           | Mode=CBC
// Expected NOT detected:
//   static_cast<int>(...) / reinterpret_cast<const unsigned char *>(...) | C++ cast operators, not the CAST cipher
//   OSSL_PROVIDER_load(nullptr, "legacy")                             | needed for CAST5 in OpenSSL 3 but algorithm-agnostic
//   EVP_CIPHER_CTX_new / EVP_EncryptUpdate / EVP_CIPHER_CTX_set_key_length | generic EVP plumbing (key length only as a property)

#include <openssl/cms.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>

#include <memory>
#include <string>
#include <vector>

#define DEFAULT_LEGACY_CIPHER EVP_cast5_cbc()

namespace {

std::vector<unsigned char> run(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv,
                               const std::vector<unsigned char> &in, int enc)
{
    std::vector<unsigned char> out(in.size() + 8);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    int total = 0;
    EVP_CipherInit_ex(ctx, cipher, nullptr, key, iv, enc);
    EVP_CipherUpdate(ctx, out.data(), &len, in.data(), static_cast<int>(in.size()));
    total = len;
    EVP_CipherFinal_ex(ctx, out.data() + total, &len);
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    out.resize(static_cast<size_t>(total));
    return out;
}

}

std::vector<unsigned char> encrypt_cbc_getter(const unsigned char key[16], const unsigned char iv[8],
                                              const std::vector<unsigned char> &plain)
{
    OSSL_PROVIDER_load(nullptr, "legacy");
    return run(EVP_cast5_cbc(), key, iv, plain, 1);
}

std::vector<unsigned char> decrypt_ecb_getter(const unsigned char key[16], const std::vector<unsigned char> &cipher)
{
    return run(EVP_cast5_ecb(), key, nullptr, cipher, 0);
}

void cfb_getters(const unsigned char key[16], const unsigned char iv[8], const std::vector<unsigned char> &data)
{
    run(EVP_cast5_cfb64(), key, iv, data, 1);
    run(EVP_cast5_cfb(), key, iv, data, 1);
}

std::vector<unsigned char> ofb_getter(const unsigned char key[16], const unsigned char iv[8],
                                      const std::vector<unsigned char> &data)
{
    return run(EVP_cast5_ofb(), key, iv, data, 1);
}

int cbc_with_40_bit_key(const unsigned char key[5], const unsigned char iv[8], unsigned char *out, int *outl,
                        const unsigned char *in, int inl)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_cast5_cbc(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_set_key_length(ctx, 5);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv);
    int ok = EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

EVP_CIPHER *fetch_by_name(OSSL_LIB_CTX *libctx)
{
    return EVP_CIPHER_fetch(libctx, "CAST5-CBC", "provider=legacy");
}

EVP_CIPHER *fetch_ecb_lowercase()
{
    return EVP_CIPHER_fetch(nullptr, "cast5-ecb", nullptr);
}

EVP_CIPHER *fetch_alias_cast()
{
    return EVP_CIPHER_fetch(nullptr, "CAST", nullptr);
}

EVP_CIPHER *fetch_alias_cast_cbc()
{
    return EVP_CIPHER_fetch(nullptr, "CAST-CBC", nullptr);
}

EVP_CIPHER *fetch_by_oid()
{
    return EVP_CIPHER_fetch(nullptr, "1.2.840.113533.7.66.10", nullptr);
}

using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

CipherPtr fetch_into_unique_ptr()
{
    return CipherPtr(EVP_CIPHER_fetch(nullptr, "CAST5-OFB", nullptr), &EVP_CIPHER_free);
}

int fetch_with_keylen_param(const unsigned char key[10], const unsigned char iv[8])
{
    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, "CAST5-CFB", "provider=legacy"), &EVP_CIPHER_free);
    size_t keylen = 10;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN, &keylen),
        OSSL_PARAM_construct_end(),
    };
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = EVP_EncryptInit_ex2(ctx, cipher.get(), key, iv, params);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

const EVP_CIPHER *get_by_name()
{
    return EVP_get_cipherbyname("cast");
}

const EVP_CIPHER *get_by_name_legacy_alias()
{
    return EVP_get_cipherbyname("cast-cbc");
}

const EVP_CIPHER *get_by_name_lowercase_mode()
{
    return EVP_get_cipherbyname("cast5-cfb");
}

const EVP_CIPHER *get_by_short_name_macro()
{
    return EVP_get_cipherbyname(SN_cast5_ofb64);
}

const EVP_CIPHER *get_by_long_name_macro()
{
    return EVP_get_cipherbyname(LN_cast5_ecb);
}

const EVP_CIPHER *get_by_nid()
{
    return EVP_get_cipherbynid(NID_cast5_cbc);
}

const EVP_CIPHER *get_by_obj()
{
    return EVP_get_cipherbyobj(OBJ_nid2obj(NID_cast5_cfb64));
}

const EVP_CIPHER *function_pointer_getter()
{
    const EVP_CIPHER *(*getter)() = EVP_cast5_cbc;
    return getter();
}

class LegacyCast {
public:
    LegacyCast()
        : cipher_(EVP_cast5_ecb())
    {
    }

    std::vector<unsigned char> encrypt(const unsigned char key[16], const std::vector<unsigned char> &in) const
    {
        auto c = cipher_;
        return run(c, key, nullptr, in, 1);
    }

private:
    const EVP_CIPHER *cipher_;
};

std::vector<unsigned char> default_legacy_cipher(const unsigned char key[16], const unsigned char iv[8],
                                                 const std::vector<unsigned char> &in)
{
    return run(DEFAULT_LEGACY_CIPHER, key, iv, in, 1);
}

int write_key_encrypted_with_cast(BIO *bio, EVP_PKEY *pkey, const std::string &pass)
{
    return PEM_write_bio_PrivateKey(bio, pkey, EVP_cast5_cbc(),
                                    reinterpret_cast<const unsigned char *>(pass.data()),
                                    static_cast<int>(pass.size()), nullptr, nullptr);
}

CMS_ContentInfo *cms_encrypt_with_cast(STACK_OF(X509) *recipients, BIO *in)
{
    return CMS_encrypt(recipients, in, EVP_cast5_cbc(), CMS_BINARY);
}
