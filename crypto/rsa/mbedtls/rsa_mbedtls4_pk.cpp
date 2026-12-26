// Mbed TLS 4.x / TF-PSA-Crypto 1.x PK layer. mbedtls/rsa.h is no longer public, mbedtls_pk_setup/mbedtls_pk_rsa are gone,
// and mbedtls_pk_sign_ext / mbedtls_pk_verify_ext take an mbedtls_pk_sigalg_t (no RNG, no options struct):
//   MBEDTLS_PK_SIGALG_RSA_PKCS1V15 (= PSA_ALG_RSA_PKCS1V15_SIGN), MBEDTLS_PK_SIGALG_RSA_PSS (= PSA_ALG_RSA_PSS_ANY_SALT),
//   MBEDTLS_PK_SIGALG_ECDSA (NOT RSA).
// RSA keys are generated/used through PSA (see rsa_mbedtls_psa.cpp, which compiles against both 3.6 and TF-PSA-Crypto).
// Expected DigitalSignature usages:
//   RSA | pk4_sign_pss             | mbedtls_pk_sign_ext arg 1 MBEDTLS_PK_SIGALG_RSA_PSS arg 3 MBEDTLS_MD_SHA256 | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | pk4_verify_pkcs1         | mbedtls_pk_verify_ext arg 1 MBEDTLS_PK_SIGALG_RSA_PKCS1V15 arg 3 MBEDTLS_MD_SHA384 | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA384withRSA
// Expected NOT detected:
//   mbedtls_pk_sign_ext arg 1 MBEDTLS_PK_SIGALG_ECDSA (pk4_ecdsa) | ECDSA
//   mbedtls_pk_parse_key (pk4_ecdsa)                              | any key type

#include <mbedtls/md.h>
#include <mbedtls/pk.h>

#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes pk4_sign_pss(mbedtls_pk_context* pk, const Bytes& hash)
{
    Bytes sig(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    mbedtls_pk_sign_ext(MBEDTLS_PK_SIGALG_RSA_PSS, pk, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(), &sig_len);
    sig.resize(sig_len);
    return sig;
}

bool pk4_verify_pkcs1(mbedtls_pk_context* pk, const Bytes& hash, const Bytes& sig)
{
    return mbedtls_pk_verify_ext(MBEDTLS_PK_SIGALG_RSA_PKCS1V15, pk, MBEDTLS_MD_SHA384, hash.data(), hash.size(), sig.data(),
                                 sig.size()) == 0;
}

Bytes pk4_ecdsa(mbedtls_pk_context* pk, const Bytes& der, const Bytes& hash)
{
    mbedtls_pk_parse_key(pk, der.data(), der.size(), nullptr, 0);
    Bytes sig(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    mbedtls_pk_sign_ext(MBEDTLS_PK_SIGALG_ECDSA, pk, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(), &sig_len);
    sig.resize(sig_len);
    return sig;
}
