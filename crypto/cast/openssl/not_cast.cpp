// False-positive traps for CAST detection in OpenSSL code. The main trap for this label in C++ is the language itself:
// static_cast / dynamic_cast / reinterpret_cast / const_cast and project macros named CAST(...) appear in almost
// every OpenSSL-using C++ file. A CAST rule must match exact OpenSSL symbols (EVP_cast5_*, CAST_set_key, ...),
// never a "cast" substring, and never a case-insensitive /cast/ regex over identifiers.
//
// Expected EncryptionAlgorithm usages:
//   (none for CAST in this file)
// Expected NOT detected:
//   static_cast<int> / reinterpret_cast<const unsigned char *> / const_cast<unsigned char *> / dynamic_cast<CipherBase *> | C++ cast operators
//   CAST(T, x) / CAST_PTR(x) / CAST_TO_INT | user macros that start with CAST; not OpenSSL's CAST_* functions
//   EVP_bf_cbc / EVP_idea_cbc / EVP_rc2_cbc / EVP_des_ede3_cbc | other 64-bit legacy-provider ciphers, not CAST
//   EVP_CIPHER_fetch(..., "CAMELLIA-128-CBC") | starts with "CA"; an unanchored "ca.*" or "cast?" regex must not match
//   EVP_get_cipherbyname("broadcast") / "cast5-cbc-hmac" | strings that contain "cast" / "cast5-cbc"; the name regex must be anchored
//   OSSL_PROVIDER_load(nullptr, "legacy") | provider load, algorithm-agnostic
//   EVP_aes_128_cbc | AES

#include <openssl/evp.h>
#include <openssl/provider.h>

#include <memory>
#include <string>
#include <vector>

#define CAST(T, x) ((T)(x))
#define CAST_PTR(x) static_cast<const unsigned char *>(static_cast<const void *>(x))
constexpr int CAST_TO_INT = 1;

struct CipherBase {
    virtual ~CipherBase() = default;
    virtual const EVP_CIPHER *cipher() const = 0;
};

struct BlowfishCipher : CipherBase {
    const EVP_CIPHER *cipher() const override { return EVP_bf_cbc(); }
};

const EVP_CIPHER *other_legacy_ciphers(int which)
{
    OSSL_PROVIDER_load(nullptr, "legacy");
    switch (which) {
    case 0:
        return EVP_idea_cbc();
    case 1:
        return EVP_rc2_cbc();
    default:
        return EVP_des_ede3_cbc();
    }
}

EVP_CIPHER *camellia_by_name()
{
    return EVP_CIPHER_fetch(nullptr, "CAMELLIA-128-CBC", nullptr);
}

const EVP_CIPHER *strings_containing_cast()
{
    if (EVP_get_cipherbyname("broadcast") != nullptr) {
        return nullptr;
    }
    return EVP_get_cipherbyname("cast5-cbc-hmac");
}

int encrypt_with_casts(const CipherBase &base, const std::string &key, const std::vector<unsigned char> &iv,
                       const std::string &plain, std::vector<unsigned char> &out)
{
    const auto *derived = dynamic_cast<const BlowfishCipher *>(&base);
    const EVP_CIPHER *cipher = derived != nullptr ? derived->cipher() : EVP_aes_128_cbc();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    out.resize(plain.size() + 16);
    EVP_EncryptInit_ex(ctx, cipher, nullptr, reinterpret_cast<const unsigned char *>(key.data()), iv.data());
    EVP_EncryptUpdate(ctx, const_cast<unsigned char *>(out.data()), &len, CAST_PTR(plain.data()),
                      static_cast<int>(plain.size()));
    int total = CAST(int, len) * CAST_TO_INT;
    EVP_CIPHER_CTX_free(ctx);
    return total;
}
