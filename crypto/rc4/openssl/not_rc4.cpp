// False-positive traps for OpenSSL RC4 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label RC4)
// Expected NOT detected:
//   EVP_rc2_cbc / EVP_rc2_40_cbc                       | RC2 (different algorithm, same "RC" family; label RC2)
//   EVP_CIPHER_fetch(..., "RC2-CBC", ...)              | RC2 by name; an RC4 regex must not be ^RC\d
//   EVP_CIPHER_fetch(..., "RC5-CBC", ...)              | RC5 by name (RC5 has no EVP_rc5 getter when OPENSSL_NO_RC5)
//   EVP_get_cipherbyname("rc2-40-cbc")                 | RC2-40: "-40" suffix must not imply RC4-40
//   SSL_CTX_set_cipher_list(ctx, "RC4-SHA:RC4-MD5")    | TLS cipher-suite string (TLS CBOM, not EncryptionAlgorithm)
//   SSL_CTX_set_cipher_list(ctx, SSL_TXT_RC4)          | TLS cipher-string macro "RC4"
//   TLS1_TXT_ECDHE_RSA_WITH_RC4_128_SHA                | TLS cipher-suite name macro
//   SSL_CTX_set_cipher_list(ctx, "HIGH:!RC4:!MD5")     | excludes RC4
//   EVP_md5 / EVP_md4                                  | digests
//   OSSL_PROVIDER_load(nullptr, "legacy")              | provider load only

#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>

const EVP_CIPHER *rc2_cbc()
{
    return EVP_rc2_cbc();
}

const EVP_CIPHER *rc2_40()
{
    return EVP_rc2_40_cbc();
}

EVP_CIPHER *rc2_by_name()
{
    return EVP_CIPHER_fetch(nullptr, "RC2-CBC", "provider=legacy");
}

EVP_CIPHER *rc5_by_name()
{
    return EVP_CIPHER_fetch(nullptr, "RC5-CBC", "provider=legacy");
}

const EVP_CIPHER *rc2_40_by_name()
{
    return EVP_get_cipherbyname("rc2-40-cbc");
}

void configure_legacy_tls(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "RC4-SHA:RC4-MD5");
    SSL_CTX_set_cipher_list(ctx, SSL_TXT_RC4);
    SSL_CTX_set_cipher_list(ctx, TLS1_TXT_ECDHE_RSA_WITH_RC4_128_SHA);
}

void configure_modern_tls(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "HIGH:!RC4:!MD5");
}

const EVP_MD *legacy_digest(bool use_md4)
{
    if (use_md4) {
        return EVP_md4();
    }
    return EVP_md5();
}

bool load_legacy()
{
    return OSSL_PROVIDER_load(nullptr, "legacy") != nullptr;
}
