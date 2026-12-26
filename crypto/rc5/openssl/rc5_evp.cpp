// OpenSSL EVP RC5 (openssl/evp.h). RC5 is disabled by default in OpenSSL builds ("enable-rc5" is needed; Debian,
// Fedora and Homebrew ship with OPENSSL_NO_RC5), so real code wraps every use in #ifndef OPENSSL_NO_RC5. OpenSSL 3.x
// serves RC5 only from the "legacy" provider. The only EVP word/round variant is RC5-32 (32-bit words, 64-bit block);
// the "12" in EVP_rc5_32_12_16_* is the DEFAULT round count (8, 12 or 16 can be set at runtime), "16" is the default
// key length in bytes (0..255 allowed).
//
// Expected EncryptionAlgorithm usages:
//   RC5 | encrypt_cbc_getter         | EVP_rc5_32_12_16_cbc                                   | Mode=CBC KeyLength=128 Rounds=12 WordSize=32
//   RC5 | decrypt_ecb_getter         | EVP_rc5_32_12_16_ecb                                   | Mode=ECB KeyLength=128 Rounds=12
//   RC5 | cfb_getters                | EVP_rc5_32_12_16_cfb64                                 | Mode=CFB
//   RC5 | cfb_getters                | EVP_rc5_32_12_16_cfb (macro alias of EVP_rc5_32_12_16_cfb64) | Mode=CFB
//   RC5 | ofb_getter                 | EVP_rc5_32_12_16_ofb                                   | Mode=OFB
//   RC5 | cbc_16_rounds_256_bit_key  | EVP_rc5_32_12_16_cbc + EVP_CTRL_SET_RC5_ROUNDS 16 + set_key_length(32) | Mode=CBC Rounds=16 KeyLength=256 (runtime args)
//   RC5 | fetch_by_name              | EVP_CIPHER_fetch(..., "RC5-CBC", ...)                  | Mode=CBC
//   RC5 | fetch_ecb_lowercase        | EVP_CIPHER_fetch(..., "rc5-ecb", ...)                  | Mode=ECB
//   RC5 | fetch_alias_rc5            | EVP_CIPHER_fetch(..., "RC5", ...)                      | Mode=CBC (alias of RC5-CBC)
//   RC5 | fetch_by_oid               | EVP_CIPHER_fetch(..., "1.2.840.113549.3.8", ...)       | Mode=CBC
//   RC5 | fetch_into_unique_ptr      | EVP_CIPHER_fetch(..., "RC5-OFB", ...)                  | Mode=OFB
//   RC5 | fetch_with_params          | EVP_CIPHER_fetch(..., "RC5-CFB", ...) + OSSL_CIPHER_PARAM_ROUNDS 16 + KEYLEN 24 | Mode=CFB Rounds=16 KeyLength=192
//   RC5 | get_by_name                | EVP_get_cipherbyname("rc5")                            | Mode=CBC
//   RC5 | get_by_name_lowercase_mode | EVP_get_cipherbyname("rc5-cfb")                        | Mode=CFB
//   RC5 | get_by_short_name_macro    | EVP_get_cipherbyname(SN_rc5_ofb64)                     | Mode=OFB
//   RC5 | get_by_long_name_macro     | EVP_get_cipherbyname(LN_rc5_ecb)                       | Mode=ECB
//   RC5 | get_by_nid                 | EVP_get_cipherbynid(NID_rc5_cbc)                       | Mode=CBC
//   RC5 | get_by_obj                 | EVP_get_cipherbyobj(OBJ_nid2obj(NID_rc5_cfb64))        | Mode=CFB
//   RC5 | function_pointer_getter    | EVP_rc5_32_12_16_cbc (address taken, no call)          | Mode=CBC
//   RC5 | LegacyRc5 ctor             | EVP_rc5_32_12_16_ecb (member initializer, auto)        | Mode=ECB
//   RC5 | default_legacy_cipher      | EVP_rc5_32_12_16_cbc (via #define; stretch: needs macro expansion) | Mode=CBC
//   RC5 | write_key_encrypted_rc5    | EVP_rc5_32_12_16_cbc (argument of PEM_write_bio_PrivateKey) | Mode=CBC
// Expected NOT detected:
//   OSSL_PROVIDER_load(nullptr, "legacy") | needed for RC5 in OpenSSL 3 but algorithm-agnostic
//   EVP_CIPHER_CTX_ctrl / EVP_CIPHER_CTX_set_key_length / OSSL_PARAM_construct_uint | generic plumbing (only property sources)

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>

#include <memory>
#include <string>
#include <vector>

#ifndef OPENSSL_NO_RC5

#define DEFAULT_LEGACY_CIPHER EVP_rc5_32_12_16_cbc()

namespace {

std::vector<unsigned char> run(EVP_CIPHER_CTX *ctx, const std::vector<unsigned char> &in)
{
    std::vector<unsigned char> out(in.size() + 8);
    int len = 0;
    int total = 0;
    EVP_CipherUpdate(ctx, out.data(), &len, in.data(), static_cast<int>(in.size()));
    total = len;
    EVP_CipherFinal_ex(ctx, out.data() + total, &len);
    total += len;
    out.resize(total);
    return out;
}

std::vector<unsigned char> run(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv,
                               const std::vector<unsigned char> &in, int enc)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CipherInit_ex(ctx, cipher, nullptr, key, iv, enc);
    auto out = run(ctx, in);
    EVP_CIPHER_CTX_free(ctx);
    return out;
}

struct CipherDeleter {
    void operator()(EVP_CIPHER *c) const { EVP_CIPHER_free(c); }
};

using CipherPtr = std::unique_ptr<EVP_CIPHER, CipherDeleter>;

} // namespace

std::vector<unsigned char> encrypt_cbc_getter(const unsigned char *key, const unsigned char *iv,
                                              const std::vector<unsigned char> &plain)
{
    return run(EVP_rc5_32_12_16_cbc(), key, iv, plain, 1);
}

std::vector<unsigned char> decrypt_ecb_getter(const unsigned char *key, const std::vector<unsigned char> &cipherText)
{
    return run(EVP_rc5_32_12_16_ecb(), key, nullptr, cipherText, 0);
}

void cfb_getters(const unsigned char *key, const unsigned char *iv, const std::vector<unsigned char> &plain)
{
    run(EVP_rc5_32_12_16_cfb64(), key, iv, plain, 1);
    run(EVP_rc5_32_12_16_cfb(), key, iv, plain, 1);
}

std::vector<unsigned char> ofb_getter(const unsigned char *key, const unsigned char *iv,
                                      const std::vector<unsigned char> &plain)
{
    return run(EVP_rc5_32_12_16_ofb(), key, iv, plain, 1);
}

std::vector<unsigned char> cbc_16_rounds_256_bit_key(const unsigned char *key32, const unsigned char *iv,
                                                     const std::vector<unsigned char> &plain)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_rc5_32_12_16_cbc(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_SET_RC5_ROUNDS, 16, nullptr);
    EVP_CIPHER_CTX_set_key_length(ctx, 32);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key32, iv);
    auto out = run(ctx, plain);
    EVP_CIPHER_CTX_free(ctx);
    return out;
}

std::vector<unsigned char> fetch_by_name(OSSL_LIB_CTX *libctx, const unsigned char *key, const unsigned char *iv,
                                         const std::vector<unsigned char> &plain)
{
    OSSL_PROVIDER *legacy = OSSL_PROVIDER_load(libctx, "legacy");
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(libctx, "RC5-CBC", nullptr);
    auto out = run(cipher, key, iv, plain, 1);
    EVP_CIPHER_free(cipher);
    OSSL_PROVIDER_unload(legacy);
    return out;
}

EVP_CIPHER *fetch_ecb_lowercase(OSSL_LIB_CTX *libctx)
{
    return EVP_CIPHER_fetch(libctx, "rc5-ecb", "provider=legacy");
}

EVP_CIPHER *fetch_alias_rc5()
{
    return EVP_CIPHER_fetch(nullptr, "RC5", nullptr);
}

EVP_CIPHER *fetch_by_oid()
{
    return EVP_CIPHER_fetch(nullptr, "1.2.840.113549.3.8", nullptr);
}

std::vector<unsigned char> fetch_into_unique_ptr(const unsigned char *key, const unsigned char *iv,
                                                 const std::vector<unsigned char> &plain)
{
    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, "RC5-OFB", nullptr));
    return run(cipher.get(), key, iv, plain, 1);
}

std::vector<unsigned char> fetch_with_params(const unsigned char *key24, const unsigned char *iv,
                                             const std::vector<unsigned char> &plain)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(nullptr, "RC5-CFB", nullptr);
    unsigned int rounds = 16;
    size_t keylen = 24;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_ROUNDS, &rounds),
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN, &keylen),
        OSSL_PARAM_construct_end(),
    };
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex2(ctx, cipher, key24, iv, params);
    auto out = run(ctx, plain);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return out;
}

const EVP_CIPHER *get_by_name()
{
    return EVP_get_cipherbyname("rc5");
}

const EVP_CIPHER *get_by_name_lowercase_mode()
{
    return EVP_get_cipherbyname("rc5-cfb");
}

const EVP_CIPHER *get_by_short_name_macro()
{
    return EVP_get_cipherbyname(SN_rc5_ofb64);
}

const EVP_CIPHER *get_by_long_name_macro()
{
    return EVP_get_cipherbyname(LN_rc5_ecb);
}

const EVP_CIPHER *get_by_nid()
{
    return EVP_get_cipherbynid(NID_rc5_cbc);
}

const EVP_CIPHER *get_by_obj()
{
    return EVP_get_cipherbyobj(OBJ_nid2obj(NID_rc5_cfb64));
}

using CipherGetter = const EVP_CIPHER *(*)();

CipherGetter function_pointer_getter()
{
    CipherGetter getter = EVP_rc5_32_12_16_cbc;
    return getter;
}

class LegacyRc5 {
public:
    LegacyRc5() : cipher_(EVP_rc5_32_12_16_ecb())
    {
    }

    int block_size() const
    {
        auto c = cipher_;
        return EVP_CIPHER_get_block_size(c);
    }

private:
    const EVP_CIPHER *cipher_;
};

const EVP_CIPHER *default_legacy_cipher()
{
    return DEFAULT_LEGACY_CIPHER;
}

int write_key_encrypted_rc5(BIO *out, EVP_PKEY *pkey, const std::string &pass)
{
    return PEM_write_bio_PrivateKey(out, pkey, EVP_rc5_32_12_16_cbc(),
                                    reinterpret_cast<const unsigned char *>(pass.data()),
                                    static_cast<int>(pass.size()), nullptr, nullptr);
}

#endif // OPENSSL_NO_RC5
