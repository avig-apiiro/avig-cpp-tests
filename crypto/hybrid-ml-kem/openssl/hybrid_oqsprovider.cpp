// oqs-provider (open-quantum-safe/oqs-provider 0.12.0 / main) loaded into OpenSSL 3.x. It adds hybrid ML-KEM KEMs and TLS
// groups under its own lower-case names, used through the same OpenSSL APIs (EVP_PKEY_CTX_new_from_name,
// SSL_CTX_set1_groups_list). The prefix names the classical part: p256/p384/p521 = NIST curves, bp256/bp384/bp512 =
// Brainpool, x25519/x448. It also registers X25519MLKEM768, SecP256r1MLKEM768, SecP256r1MLKEM512 and
// SecP384r1MLKEM1024 when OpenSSL itself does not. 0.6.0 still had Kyber round-3 hybrids; 0.12.0 does not.
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | oqs_keygen_x25519_mlkem512 | EVP_PKEY_CTX_new_from_name arg 2 "x25519_mlkem512"         | ParameterSet=ML-KEM-512 CryptoFunction=keygen
//   Hybrid-ML-KEM | oqs_keygen_p384_mlkem768   | EVP_PKEY_Q_keygen arg 3 "p384_mlkem768"                      | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | oqs_fetch_brainpool        | EVP_KEM_fetch arg 2 "bp512_mlkem1024"                         | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | oqs_tls_groups             | SSL_CTX_set1_groups_list arg 2 "p521_mlkem1024:x448_mlkem768:X25519MLKEM768" | ParameterSet=ML-KEM-1024 (first match)
//   Hybrid-ML-KEM | oqs_legacy_kyber_groups    | SSL_CTX_set1_groups_list arg 2 "x25519_kyber768:p256_kyber512" | ParameterSet=ML-KEM-768 (Kyber768 -> ML-KEM-768, as Java maps Kyber)
// Expected NOT detected:
//   OSSL_PROVIDER_load(libctx, "oqsprovider")   | loading the provider says nothing about which algorithm is used
//   (FrodoKEM/BIKE/HQC hybrids are in not_hybrid_ml_kem.cpp)

#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>

EVP_PKEY* oqs_keygen_x25519_mlkem512(OSSL_LIB_CTX* libctx)
{
    OSSL_PROVIDER* oqs = OSSL_PROVIDER_load(libctx, "oqsprovider");
    OSSL_PROVIDER* dflt = OSSL_PROVIDER_load(libctx, "default");
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(libctx, "x25519_mlkem512", nullptr);
    if (ctx != nullptr && EVP_PKEY_keygen_init(ctx) > 0)
    {
        EVP_PKEY_keygen(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    OSSL_PROVIDER_unload(dflt);
    OSSL_PROVIDER_unload(oqs);
    return pkey;
}

EVP_PKEY* oqs_keygen_p384_mlkem768(OSSL_LIB_CTX* libctx)
{
    return EVP_PKEY_Q_keygen(libctx, nullptr, "p384_mlkem768");
}

EVP_KEM* oqs_fetch_brainpool(OSSL_LIB_CTX* libctx)
{
    return EVP_KEM_fetch(libctx, "bp512_mlkem1024", "provider=oqsprovider");
}

int oqs_tls_groups(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "p521_mlkem1024:x448_mlkem768:X25519MLKEM768");
}

int oqs_legacy_kyber_groups(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "x25519_kyber768:p256_kyber512");
}
