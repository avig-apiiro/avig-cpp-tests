// Expected EncryptionAlgorithm usages:
//   (none for ChaCha20-Poly1305)
// Expected NOT detected:
//   EVP_chacha20()                                   | plain ChaCha20 stream cipher (label "ChaCha20", researched separately)
//   EVP_CIPHER_fetch(_, "ChaCha20", _)               | plain ChaCha20; a prefix/substring regex on "ChaCha20" must not also fire here as ChaCha20-Poly1305
//   EVP_get_cipherbyname(SN_chacha20)                | plain ChaCha20 ("ChaCha20")
//   EVP_aes_256_gcm()                                | AES-GCM, different AEAD
//   EVP_MAC_fetch(_, "POLY1305", _)                  | standalone Poly1305 MAC, not the AEAD
//   SSL_CTX_set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256")      | TLS cipher-suite configuration, belongs to TLS detection, not EncryptionAlgorithm
//   SSL_CTX_set_cipher_list("ECDHE-ECDSA-CHACHA20-POLY1305")       | TLS 1.2 cipher list, same reason
//   EVP_CIPHER_is_a(cipher, "ChaCha20-Poly1305")     | a name comparison on an existing cipher, not a use
//   EVP_CHACHAPOLY_TLS_TAG_LEN                       | size constant only
//   logMessage("chacha20-poly1305 disabled")         | algorithm name in an unrelated string argument

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>

#include <cstdio>

void logMessage(const char* message)
{
    std::puts(message);
}

const EVP_CIPHER* PlainChaCha20()
{
    return EVP_chacha20();
}

EVP_CIPHER* PlainChaCha20Fetched()
{
    return EVP_CIPHER_fetch(nullptr, "ChaCha20", nullptr);
}

const EVP_CIPHER* PlainChaCha20ByName()
{
    return EVP_get_cipherbyname(SN_chacha20);
}

const EVP_CIPHER* AesGcm()
{
    return EVP_aes_256_gcm();
}

EVP_MAC* StandalonePoly1305()
{
    return EVP_MAC_fetch(nullptr, "POLY1305", nullptr);
}

int ConfigureTls(SSL_CTX* ctx)
{
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256") != 1) {
        return 0;
    }
    return SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-CHACHA20-POLY1305");
}

bool IsChaChaPoly(const EVP_CIPHER* cipher)
{
    return EVP_CIPHER_is_a(cipher, "ChaCha20-Poly1305") == 1;
}

int TagLength()
{
    return EVP_CHACHAPOLY_TLS_TAG_LEN;
}

void Report()
{
    logMessage("chacha20-poly1305 disabled");
}
