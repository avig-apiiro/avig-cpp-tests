// OpenSSL 3.5.2. OpenSSL (and LibreSSL, BoringSSL, wolfSSL's compat layer) implement NO Salsa20 / XSalsa20: there is
// no EVP getter, NID, SN/LN or provider name for it. This file holds only the traps a C++ Salsa20 rule could hit.
//
// Expected EncryptionAlgorithm usages:
//   (none with label Salsa20)
// Expected NOT detected:
//   EVP_PBE_scrypt                              | scrypt KDF (Salsa20/8 core internally), not encryption
//   EVP_KDF_fetch(nullptr, "SCRYPT", nullptr) / OSSL_KDF_NAME_SCRYPT | scrypt KDF by name
//   EVP_PKEY_CTX_set1_scrypt_salt / EVP_PKEY_CTX_set_scrypt_N        | scrypt KDF parameters (EVP_PKEY_SCRYPT)
//   EVP_CIPHER_fetch(nullptr, "Salsa20", nullptr)                    | no provider ships Salsa20; always returns NULL
//   EVP_chacha20()                                                   | ChaCha20, different algorithm

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <string>
#include <vector>

int scrypt_pbe(const std::string &password, const std::vector<unsigned char> &salt, std::vector<unsigned char> &key)
{
    key.resize(32);
    return EVP_PBE_scrypt(password.data(), password.size(), salt.data(), salt.size(), 16384, 8, 1, 0, key.data(), key.size());
}

int scrypt_kdf(const std::string &password, const std::vector<unsigned char> &salt, std::vector<unsigned char> &key)
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "SCRYPT", nullptr);
    EVP_KDF *same = EVP_KDF_fetch(nullptr, OSSL_KDF_NAME_SCRYPT, nullptr);
    EVP_KDF_free(same);
    if (kdf == nullptr)
    {
        return 0;
    }
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    key.resize(32);
    int ok = EVP_KDF_derive(ctx, key.data(), key.size(), nullptr);
    EVP_KDF_CTX_free(ctx);
    return ok;
}

int scrypt_pkey(const std::string &password, const std::vector<unsigned char> &salt, std::vector<unsigned char> &key)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SCRYPT, nullptr);
    if (pctx == nullptr)
    {
        return 0;
    }
    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_CTX_set1_pbe_pass(pctx, password.data(), static_cast<int>(password.size()));
    EVP_PKEY_CTX_set1_scrypt_salt(pctx, salt.data(), static_cast<int>(salt.size()));
    EVP_PKEY_CTX_set_scrypt_N(pctx, 16384);
    size_t len = key.size();
    int ok = EVP_PKEY_derive(pctx, key.data(), &len);
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool no_salsa_cipher()
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(nullptr, "Salsa20", nullptr);
    bool found = cipher != nullptr;
    EVP_CIPHER_free(cipher);
    return found;
}

const EVP_CIPHER *chacha_instead()
{
    return EVP_chacha20();
}
