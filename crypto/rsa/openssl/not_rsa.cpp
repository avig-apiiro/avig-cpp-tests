// OpenSSL false-positive traps for RSA. The generic EVP_PKEY APIs are shared by RSA, EC, DH, DSA, X25519/Ed25519,
// SM2 and ML-KEM/ML-DSA; RSA must only be reported when the key-type argument is an RSA value:
//   constants  EVP_PKEY_RSA, EVP_PKEY_RSA2, EVP_PKEY_RSA_PSS, NID_rsaEncryption, NID_rsassaPss
//   strings    "RSA" "rsaEncryption" "1.2.840.113549.1.1.1" "2.5.8.1.1" "RSA-PSS" "RSASSA-PSS" "rsassaPss"
//              "1.2.840.113549.1.1.10" (case-insensitive)
// Everything below uses the same functions with a NON-RSA type, or mentions "RSA" in a TLS / OID / log context.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   EVP_PKEY_CTX_new_id(EVP_PKEY_EC / EVP_PKEY_DH / EVP_PKEY_X25519)      | key type is EC / DH / X25519
//   EVP_PKEY_Q_keygen(..., "EC", "P-256") / "X25519" / "ML-KEM-768"       | key type string is not RSA (variadic arg is a curve, not bits)
//   EVP_PKEY_CTX_new_from_name(..., "DH" / "ED25519" / "SM2")             | not RSA
//   EVP_SIGNATURE_fetch "ECDSA" / "ED25519" / "ML-DSA-65" / "ECDSA-SHA256" | not RSA
//   OSSL_DECODER_CTX_new_for_pkey keytype "EC"                             | not RSA
//   d2i_PrivateKey(EVP_PKEY_EC, ...)                                       | not RSA
//   EVP_DigestSignInit + EVP_DigestSign without an RSA-only call           | key type unknown (ecdsa_like_sign)
//   X509_sign(cert, pkey, EVP_sha256())                                    | key type unknown
//   EVP_PKEY_is_a(pkey, "RSA") / EVP_PKEY_get_base_id(pkey) == EVP_PKEY_RSA | a type test, not a use (type_checks); report only if the implementer opts in
//   SSL_CTX_set_cipher_list "ECDHE-RSA-AES256-GCM-SHA384:kRSA:aRSA"         | TLS cipher-suite string -> TLS detection, not EncryptionAlgorithm RSA
//   SSL_CTX_set1_sigalgs_list "RSA-PSS+SHA256:rsa_pss_rsae_sha256:RSA+SHA256" | TLS signature-scheme list -> TLS detection
//   SSL_CTX_set_ciphersuites "TLS_AES_128_GCM_SHA256"                       | TLS 1.3 suites
//   NID_rsadsi / SN_rsadsi / NID_pkcs9_emailAddress                         | RSA Data Security OID arc (1.2.840.113549), not the algorithm
//   ERR_LIB_RSA                                                             | error-library id
//   "RSA key loaded" log string, kRsaLabel identifier                        | text / identifier names
//   EVP_PKEY_CTX_new_from_name with a runtime string (from_config)          | not a literal
//   EVP_PKEY_CTX_set_dsa_paramgen_bits / EVP_PKEY_CTX_set_ec_paramgen_curve_nid | other algorithms' setters

#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/dsa.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cstdio>
#include <string>

EVP_PKEY* gen_ec_by_id()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* gen_dh_and_x25519()
{
    EVP_PKEY* dh = nullptr;
    EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, nullptr);
    EVP_PKEY_paramgen_init(dctx);
    EVP_PKEY_paramgen(dctx, &dh);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY* x = nullptr;
    EVP_PKEY_CTX* xctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    EVP_PKEY_keygen_init(xctx);
    EVP_PKEY_keygen(xctx, &x);
    EVP_PKEY_CTX_free(xctx);
    EVP_PKEY_free(dh);
    return x;
}

void gen_quick_others()
{
    EVP_PKEY* ec = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    EVP_PKEY* x = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    EVP_PKEY* kem = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768");
    EVP_PKEY_free(ec);
    EVP_PKEY_free(x);
    EVP_PKEY_free(kem);
}

void by_name_others()
{
    EVP_PKEY_CTX* a = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
    EVP_PKEY_CTX* b = EVP_PKEY_CTX_new_from_name(nullptr, "ED25519", nullptr);
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_from_name(nullptr, "SM2", nullptr);
    EVP_PKEY_CTX* d = EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, nullptr);
    EVP_PKEY_paramgen_init(d);
    EVP_PKEY_CTX_set_dsa_paramgen_bits(d, 2048);
    EVP_PKEY_CTX_free(a);
    EVP_PKEY_CTX_free(b);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_CTX_free(d);
}

void fetch_other_signatures()
{
    EVP_SIGNATURE* s1 = EVP_SIGNATURE_fetch(nullptr, "ECDSA", nullptr);
    EVP_SIGNATURE* s2 = EVP_SIGNATURE_fetch(nullptr, "ED25519", nullptr);
    EVP_SIGNATURE* s3 = EVP_SIGNATURE_fetch(nullptr, "ML-DSA-65", nullptr);
    EVP_SIGNATURE* s4 = EVP_SIGNATURE_fetch(nullptr, "ECDSA-SHA256", nullptr);
    EVP_SIGNATURE_free(s1);
    EVP_SIGNATURE_free(s2);
    EVP_SIGNATURE_free(s3);
    EVP_SIGNATURE_free(s4);
}

EVP_PKEY* load_ec(const unsigned char* data, size_t len, const unsigned char* der, long der_len)
{
    EVP_PKEY* pkey = nullptr;
    OSSL_DECODER_CTX* dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "PEM", nullptr, "EC", EVP_PKEY_KEYPAIR, nullptr, nullptr);
    OSSL_DECODER_from_data(dctx, &data, &len);
    OSSL_DECODER_CTX_free(dctx);
    const unsigned char* p = der;
    EVP_PKEY* other = d2i_PrivateKey(EVP_PKEY_EC, nullptr, &p, der_len);
    EVP_PKEY_free(other);
    return pkey;
}

size_t ecdsa_like_sign(EVP_PKEY* pkey, const unsigned char* msg, size_t len, unsigned char* sig)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(mdctx, nullptr, EVP_sha256(), nullptr, pkey);
    size_t sig_len = 512;
    EVP_DigestSign(mdctx, sig, &sig_len, msg, len);
    EVP_MD_CTX_free(mdctx);
    return sig_len;
}

int sign_cert(X509* cert, EVP_PKEY* pkey)
{
    return X509_sign(cert, pkey, EVP_sha256());
}

bool type_checks(EVP_PKEY* pkey)
{
    return EVP_PKEY_is_a(pkey, "RSA") == 1 || EVP_PKEY_get_base_id(pkey) == EVP_PKEY_RSA;
}

void configure_tls(SSL_CTX* ctx)
{
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:kRSA:aRSA:!aNULL");
    SSL_CTX_set1_sigalgs_list(ctx, "RSA-PSS+SHA256:rsa_pss_rsae_sha256:RSA+SHA256:ECDSA+SHA256");
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256");
}

void oid_arc_and_text()
{
    const char* arc = OBJ_nid2sn(NID_rsadsi);
    const char* email = OBJ_nid2sn(NID_pkcs9_emailAddress);
    static const char* kRsaLabel = SN_rsadsi;
    if (ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_RSA)
    {
        std::printf("RSA key loaded: %s %s %s\n", arc, email, kRsaLabel);
    }
}

EVP_PKEY_CTX* from_config(const std::string& key_type)
{
    return EVP_PKEY_CTX_new_from_name(nullptr, key_type.c_str(), nullptr);
}
