// False-positive traps for AES detection in OpenSSL code.
// Expected EncryptionAlgorithm usages:
//   (none for AES in this file)
// Expected NOT detected:
//   EVP_aria_256_gcm / EVP_camellia_128_cbc / EVP_sm4_cbc / EVP_des_ede3_cbc / EVP_chacha20_poly1305 | other ciphers, same EVP_<x>_<bits>_<mode> shape
//   EVP_CIPHER_fetch "ARIA-256-GCM" / "CAMELLIA-128-CBC" / "SM4-GCM" / "ChaCha20-Poly1305" | other ciphers, same name shape
//   EVP_CIPHER_fetch "AES" (fetch_bare_family) | not a valid cipher name in OpenSSL; fetch returns NULL (only an EVP_SKEY name)
//   SSL_CTX_set_cipher_list "ECDHE-RSA-AES256-GCM-SHA384" | TLS cipher-suite string; TLS config is a separate detection, not an AES EncryptionAlgorithm call
//   SSL_CTX_set_ciphersuites "TLS_AES_256_GCM_SHA384" | TLS 1.3 suite string, same reason
//   log_choice "AES-256-GCM" | string literal passed to a logging/printf call, not a crypto API
//   kAesComment | "AES" in a comment / identifier text only
//   EVP_sha256 / HMAC | digest/MAC, not AES
//   OPENSSL_ia32cap_P / AES_options | CPU capability or build-info probe, no encryption performed

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>

#include <cstdio>
#include <vector>

// kAesComment: we used to call EVP_aes_256_gcm() here, now ChaCha20-Poly1305 is used instead.
std::vector<const EVP_CIPHER*> other_getters()
{
    return {EVP_aria_256_gcm(), EVP_camellia_128_cbc(), EVP_sm4_cbc(), EVP_des_ede3_cbc(), EVP_chacha20_poly1305()};
}

std::vector<EVP_CIPHER*> other_fetches()
{
    return {EVP_CIPHER_fetch(nullptr, "ARIA-256-GCM", nullptr), EVP_CIPHER_fetch(nullptr, "CAMELLIA-128-CBC", nullptr),
            EVP_CIPHER_fetch(nullptr, "SM4-GCM", nullptr), EVP_CIPHER_fetch(nullptr, "ChaCha20-Poly1305", nullptr)};
}

EVP_CIPHER* fetch_bare_family()
{
    return EVP_CIPHER_fetch(nullptr, "AES", nullptr);
}

void configure_tls(SSL_CTX* ctx)
{
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256");
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256");
}

void log_choice()
{
    std::printf("cipher=%s\n", "AES-256-GCM");
}

unsigned int hmac_sha256(const unsigned char* key, int keyLen, const unsigned char* msg, size_t n, unsigned char* out)
{
    unsigned int outLen = 0;
    HMAC(EVP_sha256(), key, keyLen, msg, n, out, &outLen);
    return outLen;
}

const char* build_info()
{
    return AES_options();
}
