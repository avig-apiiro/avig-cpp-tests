// OpenSSL EVP Blowfish (openssl/evp.h). OpenSSL 3.x serves Blowfish only from the "legacy" provider; the EVP_bf_*
// getters still exist in 3.x (not deprecated), the provider must be loaded for EVP_CipherInit_ex to succeed.
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | encrypt_cbc_getter           | EVP_bf_cbc                                      | Mode=CBC KeyLength=128 (EVP default)
//   Blowfish | decrypt_ecb_getter           | EVP_bf_ecb                                      | Mode=ECB
//   Blowfish | cfb_getters                  | EVP_bf_cfb64                                    | Mode=CFB
//   Blowfish | cfb_getters                  | EVP_bf_cfb (macro alias of EVP_bf_cfb64 in OpenSSL/LibreSSL, a function in BoringSSL) | Mode=CFB
//   Blowfish | ofb_getter                   | EVP_bf_ofb                                      | Mode=OFB
//   Blowfish | cbc_with_256_bit_key         | EVP_bf_cbc + EVP_CIPHER_CTX_set_key_length(ctx, 32) | Mode=CBC KeyLength=256 (runtime arg, bytes)
//   Blowfish | fetch_by_name                | EVP_CIPHER_fetch(..., "BF-CBC", ...)            | Mode=CBC
//   Blowfish | fetch_ecb_lowercase          | EVP_CIPHER_fetch(..., "bf-ecb", ...)            | Mode=ECB
//   Blowfish | fetch_alias_bf               | EVP_CIPHER_fetch(..., "BF", ...)                | Mode=CBC (alias of BF-CBC)
//   Blowfish | fetch_alias_blowfish         | EVP_CIPHER_fetch(..., "BLOWFISH", ...)          | Mode=CBC (alias of BF-CBC)
//   Blowfish | fetch_by_oid                 | EVP_CIPHER_fetch(..., "1.3.6.1.4.1.3029.1.2", ...) | Mode=CBC
//   Blowfish | fetch_into_unique_ptr        | EVP_CIPHER_fetch(..., "BF-OFB", ...)            | Mode=OFB
//   Blowfish | fetch_with_keylen_param      | EVP_CIPHER_fetch(..., "BF-CFB", ...) + OSSL_CIPHER_PARAM_KEYLEN 24 | Mode=CFB KeyLength=192
//   Blowfish | get_by_name                  | EVP_get_cipherbyname("blowfish")                | Mode=CBC
//   Blowfish | get_by_name_lowercase_mode   | EVP_get_cipherbyname("bf-cfb")                  | Mode=CFB
//   Blowfish | get_by_short_name_macro      | EVP_get_cipherbyname(SN_bf_ofb64)               | Mode=OFB
//   Blowfish | get_by_long_name_macro       | EVP_get_cipherbyname(LN_bf_ecb)                 | Mode=ECB
//   Blowfish | get_by_nid                   | EVP_get_cipherbynid(NID_bf_cbc)                 | Mode=CBC
//   Blowfish | get_by_obj                   | EVP_get_cipherbyobj(OBJ_nid2obj(NID_bf_cfb64))  | Mode=CFB
//   Blowfish | function_pointer_getter      | EVP_bf_cbc (address taken, no call)             | Mode=CBC
//   Blowfish | LegacyBlowfish ctor          | EVP_bf_ecb (member initializer, auto)           | Mode=ECB
//   Blowfish | default_legacy_cipher        | EVP_bf_cbc (via #define; stretch: needs macro expansion) | Mode=CBC
//   Blowfish | write_key_encrypted_with_bf  | EVP_bf_cbc (argument of PEM_write_bio_PrivateKey) | Mode=CBC
// Expected NOT detected:
//   OSSL_PROVIDER_load(nullptr, "legacy") | needed for Blowfish in OpenSSL 3 but algorithm-agnostic
//   EVP_CIPHER_CTX_new / EVP_EncryptUpdate / EVP_CIPHER_CTX_set_key_length | generic EVP plumbing (key length only as a property)

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>

#include <memory>
#include <string>
#include <vector>

#define DEFAULT_LEGACY_CIPHER EVP_bf_cbc()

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
    out.resize(total);
    return out;
}

}

std::vector<unsigned char> encrypt_cbc_getter(const unsigned char key[16], const unsigned char iv[8],
                                              const std::vector<unsigned char> &plain)
{
    OSSL_PROVIDER_load(nullptr, "legacy");
    return run(EVP_bf_cbc(), key, iv, plain, 1);
}

std::vector<unsigned char> decrypt_ecb_getter(const unsigned char key[16], const std::vector<unsigned char> &cipher)
{
    return run(EVP_bf_ecb(), key, nullptr, cipher, 0);
}

void cfb_getters(const unsigned char key[16], const unsigned char iv[8], const std::vector<unsigned char> &data)
{
    run(EVP_bf_cfb64(), key, iv, data, 1);
    run(EVP_bf_cfb(), key, iv, data, 1);
}

std::vector<unsigned char> ofb_getter(const unsigned char key[16], const unsigned char iv[8],
                                      const std::vector<unsigned char> &data)
{
    return run(EVP_bf_ofb(), key, iv, data, 1);
}

int cbc_with_256_bit_key(const unsigned char key[32], const unsigned char iv[8], unsigned char *out, int *outl,
                         const unsigned char *in, int inl)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_set_key_length(ctx, 32);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv);
    int ok = EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

EVP_CIPHER *fetch_by_name(OSSL_LIB_CTX *libctx)
{
    return EVP_CIPHER_fetch(libctx, "BF-CBC", "provider=legacy");
}

EVP_CIPHER *fetch_ecb_lowercase()
{
    return EVP_CIPHER_fetch(nullptr, "bf-ecb", nullptr);
}

EVP_CIPHER *fetch_alias_bf()
{
    return EVP_CIPHER_fetch(nullptr, "BF", nullptr);
}

EVP_CIPHER *fetch_alias_blowfish()
{
    return EVP_CIPHER_fetch(nullptr, "BLOWFISH", nullptr);
}

EVP_CIPHER *fetch_by_oid()
{
    return EVP_CIPHER_fetch(nullptr, "1.3.6.1.4.1.3029.1.2", nullptr);
}

using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

CipherPtr fetch_into_unique_ptr()
{
    return CipherPtr(EVP_CIPHER_fetch(nullptr, "BF-OFB", nullptr), &EVP_CIPHER_free);
}

int fetch_with_keylen_param(const unsigned char key[24], const unsigned char iv[8])
{
    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, "BF-CFB", "provider=legacy"), &EVP_CIPHER_free);
    size_t keylen = 24;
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
    return EVP_get_cipherbyname("blowfish");
}

const EVP_CIPHER *get_by_name_lowercase_mode()
{
    return EVP_get_cipherbyname("bf-cfb");
}

const EVP_CIPHER *get_by_short_name_macro()
{
    return EVP_get_cipherbyname(SN_bf_ofb64);
}

const EVP_CIPHER *get_by_long_name_macro()
{
    return EVP_get_cipherbyname(LN_bf_ecb);
}

const EVP_CIPHER *get_by_nid()
{
    return EVP_get_cipherbynid(NID_bf_cbc);
}

const EVP_CIPHER *get_by_obj()
{
    return EVP_get_cipherbyobj(OBJ_nid2obj(NID_bf_cfb64));
}

const EVP_CIPHER *function_pointer_getter()
{
    const EVP_CIPHER *(*getter)() = EVP_bf_cbc;
    return getter();
}

class LegacyBlowfish {
public:
    LegacyBlowfish()
        : cipher_(EVP_bf_ecb())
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

int write_key_encrypted_with_bf(BIO *bio, EVP_PKEY *pkey, const std::string &pass)
{
    return PEM_write_bio_PrivateKey(bio, pkey, EVP_bf_cbc(),
                                    reinterpret_cast<const unsigned char *>(pass.data()),
                                    static_cast<int>(pass.size()), nullptr, nullptr);
}
