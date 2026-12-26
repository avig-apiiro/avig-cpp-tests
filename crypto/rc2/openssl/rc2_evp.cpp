// Expected EncryptionAlgorithm usages:
//   RC2 | encrypt_cbc_with_getter        | EVP_rc2_cbc                                      | KeyLength=128 Mode=CBC
//   RC2 | decrypt_ecb_with_getter        | EVP_rc2_ecb                                      | KeyLength=128 Mode=ECB
//   RC2 | export_grade_getters           | EVP_rc2_40_cbc                                   | KeyLength=40 Mode=CBC
//   RC2 | export_grade_getters           | EVP_rc2_64_cbc                                   | KeyLength=64 Mode=CBC
//   RC2 | stream_mode_getters            | EVP_rc2_cfb64                                    | KeyLength=128 Mode=CFB
//   RC2 | stream_mode_getters            | EVP_rc2_cfb (macro alias of EVP_rc2_cfb64)       | KeyLength=128 Mode=CFB
//   RC2 | stream_mode_getters            | EVP_rc2_ofb                                      | KeyLength=128 Mode=OFB
//   RC2 | set_effective_key_bits         | EVP_rc2_cbc (+ EVP_CTRL_SET_RC2_KEY_BITS 40)     | KeyLength=40 Mode=CBC
//   RC2 | set_effective_key_bits_param   | EVP_CIPHER_fetch(..., "RC2-CBC", ...) (+ OSSL_CIPHER_PARAM_RC2_KEYBITS 64) | KeyLength=64 Mode=CBC
//   RC2 | fetch_by_name                  | EVP_CIPHER_fetch(..., "RC2-CBC", ...)            | KeyLength=128 Mode=CBC
//   RC2 | fetch_by_alias                 | EVP_CIPHER_fetch(..., "rc2", ...)                | KeyLength=128 Mode=CBC (alias)
//   RC2 | fetch_by_alias                 | EVP_CIPHER_fetch(..., "RC2-128", ...)            | KeyLength=128 Mode=CBC (alias)
//   RC2 | fetch_by_alias                 | EVP_CIPHER_fetch(..., "RC2-40", ...)             | KeyLength=40 Mode=CBC (alias)
//   RC2 | fetch_by_alias                 | EVP_CIPHER_fetch(..., "rc2-64-cbc", ...)         | KeyLength=64 Mode=CBC
//   RC2 | fetch_ecb_into_unique_ptr      | EVP_CIPHER_fetch(..., "RC2-ECB", ...)            | KeyLength=128 Mode=ECB
//   RC2 | fetch_by_oid                   | EVP_CIPHER_fetch(..., "1.2.840.113549.3.2", ...) | KeyLength=128 Mode=CBC
//   RC2 | get_by_name                    | EVP_get_cipherbyname("rc2-ofb")                  | KeyLength=128 Mode=OFB
//   RC2 | get_by_short_name_macro        | EVP_get_cipherbyname(SN_rc2_cfb64)               | KeyLength=128 Mode=CFB
//   RC2 | get_by_long_name_macro         | EVP_get_cipherbyname(LN_rc2_40_cbc)              | KeyLength=40 Mode=CBC
//   RC2 | get_by_nid                     | EVP_get_cipherbynid(NID_rc2_ecb)                 | KeyLength=128 Mode=ECB
//   RC2 | function_pointer_getter        | EVP_rc2_cbc (address taken, no call)             | KeyLength=128 Mode=CBC
//   RC2 | LegacyRc2Cipher ctor           | EVP_rc2_64_cbc (member initializer)              | KeyLength=64 Mode=CBC
//   RC2 | default_legacy_cipher          | EVP_rc2_ecb (via #define; stretch: needs macro expansion) | KeyLength=128 Mode=ECB
//   RC2 | smime_encrypt_rc2_40           | EVP_rc2_40_cbc (argument of PKCS7_encrypt)       | KeyLength=40 Mode=CBC
//   RC2 | write_key_encrypted_with_rc2   | EVP_rc2_cbc (argument of PEM_write_bio_PKCS8PrivateKey) | KeyLength=128 Mode=CBC
//   RC2 | pkcs12_legacy_cert_pbe         | NID_pbe_WithSHA1And40BitRC2_CBC (PKCS12_create nid_cert) | KeyLength=40 Mode=CBC (PKCS#12 PBE)
//   RC2 | pkcs8_pbe_128                  | NID_pbe_WithSHA1And128BitRC2_CBC (PKCS8_encrypt) | KeyLength=128 Mode=CBC (PKCS#12 PBE)
//   RC2 | pkcs8_pbes1_md5                | NID_pbeWithMD5AndRC2_CBC (PKCS8_encrypt)         | KeyLength=64 Mode=CBC (PBES1)
// Expected NOT detected:
//   OSSL_PROVIDER_load(nullptr, "legacy") | needed for RC2 in OpenSSL 3 but algorithm-agnostic
//   EVP_CIPHER_CTX_new / EVP_EncryptUpdate | generic EVP plumbing

#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/pkcs7.h>
#include <openssl/provider.h>

#include <memory>
#include <vector>

#define kDefaultLegacyCipher EVP_rc2_ecb

namespace {

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

void load_legacy_provider()
{
    OSSL_PROVIDER_load(nullptr, "legacy");
}

std::vector<unsigned char> run(const EVP_CIPHER* cipher, const unsigned char* key, const unsigned char* iv,
                               const std::vector<unsigned char>& in, int enc)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(in.size() + 8);
    int len = 0;
    int total = 0;
    EVP_CipherInit_ex(ctx.get(), cipher, nullptr, key, iv, enc);
    EVP_CipherUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size()));
    total = len;
    EVP_CipherFinal_ex(ctx.get(), out.data() + total, &len);
    out.resize(total + len);
    return out;
}

}

std::vector<unsigned char> encrypt_cbc_with_getter(const unsigned char* key, const unsigned char* iv,
                                                   const std::vector<unsigned char>& plain)
{
    load_legacy_provider();
    return run(EVP_rc2_cbc(), key, iv, plain, 1);
}

std::vector<unsigned char> decrypt_ecb_with_getter(const unsigned char* key, const std::vector<unsigned char>& cipherText)
{
    return run(EVP_rc2_ecb(), key, nullptr, cipherText, 0);
}

void export_grade_getters(const EVP_CIPHER** forty, const EVP_CIPHER** sixtyFour)
{
    *forty = EVP_rc2_40_cbc();
    *sixtyFour = EVP_rc2_64_cbc();
}

void stream_mode_getters(const EVP_CIPHER** out)
{
    out[0] = EVP_rc2_cfb64();
    out[1] = EVP_rc2_cfb();
    out[2] = EVP_rc2_ofb();
}

// The 128-bit key is expanded with only 40 effective bits: KeyLength comes from the ctrl argument, not the getter.
bool set_effective_key_bits(const unsigned char* key, const unsigned char* iv)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    EVP_EncryptInit_ex(ctx.get(), EVP_rc2_cbc(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_set_key_length(ctx.get(), 16);
    EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_SET_RC2_KEY_BITS, 40, nullptr);
    return EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) == 1;
}

bool set_effective_key_bits_param(const unsigned char* key, const unsigned char* iv)
{
    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, "RC2-CBC", "provider=legacy"), &EVP_CIPHER_free);
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    size_t keyBits = 64;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_RC2_KEYBITS, &keyBits),
        OSSL_PARAM_construct_end(),
    };
    return EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key, iv, params) == 1;
}

std::vector<unsigned char> fetch_by_name(const unsigned char* key, const unsigned char* iv,
                                         const std::vector<unsigned char>& plain)
{
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(nullptr, "RC2-CBC", nullptr);
    auto out = run(cipher, key, iv, plain, 1);
    EVP_CIPHER_free(cipher);
    return out;
}

void fetch_by_alias(OSSL_LIB_CTX* libctx)
{
    EVP_CIPHER* lower = EVP_CIPHER_fetch(libctx, "rc2", nullptr);
    EVP_CIPHER* full = EVP_CIPHER_fetch(libctx, "RC2-128", nullptr);
    EVP_CIPHER* forty = EVP_CIPHER_fetch(libctx, "RC2-40", "provider=legacy");
    EVP_CIPHER* sixtyFour = EVP_CIPHER_fetch(libctx, "rc2-64-cbc", nullptr);
    EVP_CIPHER_free(lower);
    EVP_CIPHER_free(full);
    EVP_CIPHER_free(forty);
    EVP_CIPHER_free(sixtyFour);
}

CipherPtr fetch_ecb_into_unique_ptr(OSSL_LIB_CTX* libctx)
{
    return CipherPtr(EVP_CIPHER_fetch(libctx, "RC2-ECB", nullptr), &EVP_CIPHER_free);
}

EVP_CIPHER* fetch_by_oid()
{
    return EVP_CIPHER_fetch(nullptr, "1.2.840.113549.3.2", nullptr);
}

const EVP_CIPHER* get_by_name()
{
    return EVP_get_cipherbyname("rc2-ofb");
}

const EVP_CIPHER* get_by_short_name_macro()
{
    return EVP_get_cipherbyname(SN_rc2_cfb64);
}

const EVP_CIPHER* get_by_long_name_macro()
{
    return EVP_get_cipherbyname(LN_rc2_40_cbc);
}

const EVP_CIPHER* get_by_nid()
{
    return EVP_get_cipherbynid(NID_rc2_ecb);
}

using CipherGetter = const EVP_CIPHER* (*)();

CipherGetter function_pointer_getter()
{
    CipherGetter getter = &EVP_rc2_cbc;
    return getter;
}

class LegacyRc2Cipher {
public:
    LegacyRc2Cipher() : cipher_(EVP_rc2_64_cbc()) {}

    int block_size() const
    {
        return EVP_CIPHER_get_block_size(cipher_);
    }

private:
    const EVP_CIPHER* cipher_;
};

const EVP_CIPHER* default_legacy_cipher()
{
    return kDefaultLegacyCipher();
}

PKCS7* smime_encrypt_rc2_40(STACK_OF(X509)* recipients, BIO* in)
{
    return PKCS7_encrypt(recipients, in, EVP_rc2_40_cbc(), PKCS7_BINARY);
}

int write_key_encrypted_with_rc2(BIO* out, EVP_PKEY* key, char* pass)
{
    auto cipher = EVP_rc2_cbc();
    return PEM_write_bio_PKCS8PrivateKey(out, key, cipher, nullptr, 0, nullptr, pass);
}

PKCS12* pkcs12_legacy_cert_pbe(EVP_PKEY* key, X509* cert, const char* pass)
{
    return PKCS12_create(pass, "legacy", key, cert, nullptr, NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
                         NID_pbe_WithSHA1And40BitRC2_CBC, PKCS12_DEFAULT_ITER, 1, 0);
}

X509_SIG* pkcs8_pbe_128(PKCS8_PRIV_KEY_INFO* p8, const char* pass)
{
    unsigned char salt[8] = {};
    return PKCS8_encrypt(NID_pbe_WithSHA1And128BitRC2_CBC, nullptr, pass, -1, salt, sizeof(salt),
                         PKCS12_DEFAULT_ITER, p8);
}

X509_SIG* pkcs8_pbes1_md5(PKCS8_PRIV_KEY_INFO* p8, const char* pass)
{
    unsigned char salt[8] = {};
    return PKCS8_encrypt(NID_pbeWithMD5AndRC2_CBC, nullptr, pass, -1, salt, sizeof(salt), 2048, p8);
}
