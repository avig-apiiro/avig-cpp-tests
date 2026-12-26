// OpenSSL 3.x EVP API. In 3.x every RC4 cipher lives in the "legacy" provider; the getters still return a non-NULL
// EVP_CIPHER, and the cipher fails at EVP_*Init time unless the legacy provider is loaded. Names accepted by
// EVP_CIPHER_fetch / EVP_get_cipherbyname are case-insensitive: "RC4", "RC4-40", "RC4-HMAC-MD5", OID
// "1.2.840.113549.3.4". "ARC4" / "ARCFOUR" are NOT OpenSSL names (fetch returns NULL).
//
// Expected EncryptionAlgorithm usages:
//   RC4 | encrypt_rc4                  | EVP_rc4                                   | KeyLength=128
//   RC4 | encrypt_rc4_40               | EVP_rc4_40                                | KeyLength=40
//   RC4 | stitched_rc4_hmac_md5        | EVP_rc4_hmac_md5                          | KeyLength=128 Variant=RC4-HMAC-MD5
//   RC4 | fetch_rc4                    | EVP_CIPHER_fetch(..., "RC4", ...)         | KeyLength=128
//   RC4 | fetch_rc4_40_lowercase       | EVP_CIPHER_fetch(..., "rc4-40", ...)      | KeyLength=40
//   RC4 | fetch_stitched               | EVP_CIPHER_fetch(..., "RC4-HMAC-MD5", ...)| KeyLength=128 Variant=RC4-HMAC-MD5
//   RC4 | fetch_by_oid                 | EVP_CIPHER_fetch(..., "1.2.840.113549.3.4", ...) | KeyLength=128
//   RC4 | by_name                      | EVP_get_cipherbyname("rc4")               | KeyLength=128
//   RC4 | by_name_macro                | EVP_get_cipherbyname(SN_rc4_40)           | KeyLength=40
//   RC4 | by_nid                       | EVP_get_cipherbynid(NID_rc4)              | KeyLength=128
//   RC4 | kRc4CipherName constant      | "RC4" (constexpr string later passed to EVP_CIPHER_fetch) | KeyLength=128
//   RC4 | rc4_getter function pointer  | EVP_rc4 (address taken, no call)          | KeyLength=128
//   RC4 | rc4_with_256_bit_key         | EVP_rc4 + EVP_CIPHER_CTX_set_key_length(ctx, 32) | KeyLength=256 (runtime override; stretch)
//   RC4 | rc4_bio_filter               | EVP_rc4 (argument of BIO_set_cipher)      | KeyLength=128
//   RC4 | derive_rc4_key               | EVP_rc4 (argument of EVP_BytesToKey)      | KeyLength=128
// Expected NOT detected:
//   OSSL_PROVIDER_load(..., "legacy")   | provider load only; also used for MD4, DES, Blowfish, ...
//   EVP_md5 in derive_rc4_key           | digest, not RC4
//   EVP_EncryptUpdate / EVP_CipherInit_ex2 | generic plumbing; algorithm is decided by the EVP_CIPHER argument

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/provider.h>
#include <openssl/bio.h>

#include <memory>
#include <string>
#include <vector>

namespace {

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using FetchedCipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

constexpr const char *kRc4CipherName = "RC4";

bool load_legacy_provider()
{
    return OSSL_PROVIDER_load(nullptr, "legacy") != nullptr && OSSL_PROVIDER_load(nullptr, "default") != nullptr;
}

std::vector<unsigned char> run_cipher(const EVP_CIPHER *cipher, const unsigned char *key,
                                      const std::vector<unsigned char> &in)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(in.size());
    int len = 0;
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key, nullptr) != 1) {
        return {};
    }
    if (EVP_EncryptUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size())) != 1) {
        return {};
    }
    return out;
}

}

std::vector<unsigned char> encrypt_rc4(const unsigned char (&key)[16], const std::vector<unsigned char> &in)
{
    load_legacy_provider();
    return run_cipher(EVP_rc4(), key, in);
}

std::vector<unsigned char> encrypt_rc4_40(const unsigned char (&key)[5], const std::vector<unsigned char> &in)
{
    load_legacy_provider();
    auto cipher = EVP_rc4_40();
    return run_cipher(cipher, key, in);
}

int stitched_rc4_hmac_md5(const unsigned char *key, unsigned char *mac_key)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (EVP_CipherInit_ex(ctx.get(), EVP_rc4_hmac_md5(), nullptr, key, nullptr, 1) != 1) {
        return 0;
    }
    return EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_MAC_KEY, 16, mac_key);
}

FetchedCipherPtr fetch_rc4(OSSL_LIB_CTX *libctx)
{
    return FetchedCipherPtr(EVP_CIPHER_fetch(libctx, "RC4", "provider=legacy"), &EVP_CIPHER_free);
}

FetchedCipherPtr fetch_rc4_40_lowercase()
{
    return FetchedCipherPtr(EVP_CIPHER_fetch(nullptr, "rc4-40", nullptr), &EVP_CIPHER_free);
}

EVP_CIPHER *fetch_stitched()
{
    return EVP_CIPHER_fetch(nullptr, "RC4-HMAC-MD5", "provider=legacy");
}

EVP_CIPHER *fetch_by_oid()
{
    return EVP_CIPHER_fetch(nullptr, "1.2.840.113549.3.4", nullptr);
}

EVP_CIPHER *fetch_by_constant()
{
    return EVP_CIPHER_fetch(nullptr, kRc4CipherName, nullptr);
}

const EVP_CIPHER *by_name()
{
    return EVP_get_cipherbyname("rc4");
}

const EVP_CIPHER *by_name_macro()
{
    return EVP_get_cipherbyname(SN_rc4_40);
}

const EVP_CIPHER *by_nid()
{
    return EVP_get_cipherbynid(NID_rc4);
}

using CipherGetter = const EVP_CIPHER *(*)();

std::vector<unsigned char> rc4_getter(const unsigned char *key, const std::vector<unsigned char> &in)
{
    CipherGetter getter = &EVP_rc4;
    return run_cipher(getter(), key, in);
}

int rc4_with_256_bit_key(const unsigned char (&key)[32])
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (EVP_EncryptInit_ex(ctx.get(), EVP_rc4(), nullptr, nullptr, nullptr) != 1) {
        return 0;
    }
    if (EVP_CIPHER_CTX_set_key_length(ctx.get(), 32) != 1) {
        return 0;
    }
    return EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, nullptr);
}

BIO *rc4_bio_filter(BIO *sink, const unsigned char *key)
{
    BIO *cipher_bio = BIO_new(BIO_f_cipher());
    if (BIO_set_cipher(cipher_bio, EVP_rc4(), key, nullptr, 1) != 1) {
        BIO_free(cipher_bio);
        return nullptr;
    }
    return BIO_push(cipher_bio, sink);
}

int derive_rc4_key(const std::string &password, unsigned char (&key)[16])
{
    return EVP_BytesToKey(EVP_rc4(), EVP_md5(), nullptr,
                          reinterpret_cast<const unsigned char *>(password.data()),
                          static_cast<int>(password.size()), 1, key, nullptr);
}
