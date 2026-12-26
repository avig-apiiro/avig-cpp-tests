// False-positive traps for the DH label in OpenSSL code. ECDH and X25519/X448 are key agreement too, but LIM maps them
// to the "EC" label (Java/Kotlin/Scala/Node EcdhKeyExchange.json and XdhKeyExchange.json set "algorithm": "EC").
// TLS configuration that enables or parameterises DHE belongs to a TLS config (Types ["Tls"]), as Python.TLS.json does
// with set_ecdh_curve / set_tmp_ecdh; no other language tags TLS DH settings with "algorithm": "DH".
// Expected EncryptionAlgorithm usages:
//   (none for DH)
// Expected NOT detected:
//   ecdh_keygen: EVP_PKEY_CTX_new_from_name "EC" + group "P-256"            | ECDH -> label EC (other agent)
//   ecdh_keygen_by_id: EVP_PKEY_CTX_new_id EVP_PKEY_EC + set_ec_paramgen_curve_nid | EC
//   x25519_keygen: EVP_PKEY_CTX_new_id EVP_PKEY_X25519 / EVP_PKEY_Q_keygen "X25519" | XDH -> label EC
//   ecdh_derive: EVP_PKEY_derive_* + EVP_PKEY_CTX_set_ecdh_cofactor_mode / set_ecdh_kdf_type | ECDH-only setters; "ecdh" contains "dh"
//   ecdh_lowlevel: ECDH_compute_key                                         | ECDH, name contains "DH"
//   ec_group_name: EVP_PKEY_CTX_set_group_name(ctx, "prime256v1")           | same setter as DH, EC curve value
//   tls_dh_params: SSL_CTX_set_dh_auto / SSL_CTX_set0_tmp_dh_pkey           | TLS config (Types Tls), not EncryptionAlgorithm
//   tls_dh_params: SSL_CTX_set_tmp_dh / SSL_CTX_set_tmp_dh_callback (deprecated) | TLS config
//   tls_dhe_ciphers: SSL_CTX_set_cipher_list "DHE-RSA-AES256-GCM-SHA384:ECDHE-..." | TLS cipher-suite string (TlsCipherList), ECDHE contains "DHE"
//   tls_ffdhe_groups: SSL_CTX_set1_groups_list "ffdhe2048:X25519"            | TLS groups (TlsGroups), not a DH key
//   hpke_dhkem: OSSL_HPKE_SUITE with OSSL_HPKE_KEM_ID_X25519 ("DHKEM")      | DHKEM is EC/X25519-based HPKE KEM
//   dsa_paramgen: EVP_PKEY_CTX_new_id EVP_PKEY_DSA + OSSL_PKEY_PARAM_FFC_PBITS | DSA uses the same FFC p/q/g params
//   x942_kdf: EVP_KDF_fetch "X942KDF-ASN1"                                  | a KDF, not the DH primitive
//   kdh_strings: string literals "DHE", "kDHE", "dhKeyAgreement" in a log message | not an API argument

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>

#include <cstdio>
#include <memory>

namespace
{
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
}

EVP_PKEY* ecdh_keygen()
{
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0)
    {
        return nullptr;
    }
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>("P-256"), 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX_set_params(ctx.get(), params);
    EVP_PKEY_generate(ctx.get(), &key);
    return key;
}

EVP_PKEY* ecdh_keygen_by_id()
{
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) > 0)
    {
        EVP_PKEY_keygen(ctx.get(), &key);
    }
    return key;
}

EVP_PKEY* x25519_keygen()
{
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0)
    {
        EVP_PKEY_keygen(ctx.get(), &key);
    }
    EVP_PKEY_free(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
    return key;
}

size_t ecdh_derive(EVP_PKEY* own, EVP_PKEY* peer, unsigned char* out, size_t outLen)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0)
    {
        return 0;
    }
    EVP_PKEY_CTX_set_ecdh_cofactor_mode(ctx.get(), 1);
    EVP_PKEY_CTX_set_ecdh_kdf_type(ctx.get(), EVP_PKEY_ECDH_KDF_X9_63);
    if (EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0 || EVP_PKEY_derive(ctx.get(), out, &outLen) <= 0)
    {
        return 0;
    }
    return outLen;
}

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/ecdh.h>

int ecdh_lowlevel(unsigned char* out, size_t outLen, const EC_POINT* peer, const EC_KEY* own)
{
    return ECDH_compute_key(out, outLen, peer, own, nullptr);
}

int ec_group_name(EVP_PKEY_CTX* ctx)
{
    return EVP_PKEY_CTX_set_group_name(ctx, "prime256v1");
}

void tls_dh_params(SSL_CTX* sslCtx, EVP_PKEY* dhParams, DH* legacyDh)
{
    SSL_CTX_set_dh_auto(sslCtx, 1);
    SSL_CTX_set0_tmp_dh_pkey(sslCtx, dhParams);
    SSL_CTX_set_tmp_dh(sslCtx, legacyDh);
}

void tls_dhe_ciphers(SSL_CTX* sslCtx)
{
    SSL_CTX_set_cipher_list(sslCtx, "DHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:!kDHE");
}

void tls_ffdhe_groups(SSL_CTX* sslCtx)
{
    SSL_CTX_set1_groups_list(sslCtx, "ffdhe2048:X25519:P-256");
}

OSSL_HPKE_CTX* hpke_dhkem()
{
    OSSL_HPKE_SUITE suite = {OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256, OSSL_HPKE_AEAD_ID_AES_GCM_128};
    return OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER, nullptr, nullptr);
}

EVP_PKEY* dsa_paramgen()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_paramgen_init(ctx.get()) <= 0)
    {
        return nullptr;
    }
    size_t bits = 2048;
    OSSL_PARAM settings[] = {
        OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_FFC_PBITS, &bits),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX_set_params(ctx.get(), settings);
    EVP_PKEY_paramgen(ctx.get(), &params);
    return params;
}

EVP_KDF* x942_kdf()
{
    return EVP_KDF_fetch(nullptr, "X942KDF-ASN1", nullptr);
}

void kdh_strings(const char* suite)
{
    std::printf("negotiated %s (DHE, kDHE, dhKeyAgreement)\n", suite);
}
