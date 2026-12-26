// wolfSSL OpenSSL compatibility layer (--enable-opensslextra): wolfssl/openssl/ssl.h #defines the OpenSSL names
// (SSL_CTX_set1_groups_list -> wolfSSL_CTX_set1_groups_list, SSL_CTX_set1_curves_list -> wolfSSL_CTX_set1_curves_list),
// so the call text is identical to OpenSSL; only the include path differs (wolfssl/openssl/ssl).
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | compat_groups_list  | SSL_CTX_set1_groups_list arg 2 "X25519MLKEM768:X25519"     | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | compat_curves_list  | SSL_CTX_set1_curves_list arg 2 "SecP384r1MLKEM1024"       | ParameterSet=ML-KEM-1024
// Expected NOT detected:
//   SSL_CTX_new / TLS_client_method       | algorithm-agnostic

#include <wolfssl/options.h>
#include <wolfssl/openssl/ssl.h>

int compat_groups_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
}

int compat_curves_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_curves_list(ctx, "SecP384r1MLKEM1024");
}
