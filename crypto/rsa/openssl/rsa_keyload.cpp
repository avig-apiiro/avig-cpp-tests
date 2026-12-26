// OpenSSL RSA key loading / conversion. The generic loaders (PEM_read_bio_PrivateKey, d2i_AutoPrivateKey,
// OSSL_DECODER with a NULL keytype) accept any key type and do NOT name RSA. Detect only the shapes that name RSA:
// RSA in the function name (PEM_*RSA*, d2i_/i2d_RSA*, EVP_PKEY_*_RSA, SSL_*_use_RSAPrivateKey*), a keytype string
// argument ("RSA"), or a key-type constant argument (EVP_PKEY_RSA).
// Expected EncryptionAlgorithm usages:
//   RSA | load_pem_private_legacy  | PEM_read_bio_RSAPrivateKey (deprecated 3.0)        | key load, no CryptoFunction (parity with Java KeyFactory.getInstance("RSA"))
//   RSA | load_pem_public_legacy   | PEM_read_bio_RSA_PUBKEY (deprecated 3.0)           | key load (SubjectPublicKeyInfo)
//   RSA | load_pem_pkcs1_public    | PEM_read_RSAPublicKey (deprecated 3.0, FILE*)      | key load (PKCS#1 RSAPublicKey)
//   RSA | write_pem_private_legacy | PEM_write_bio_RSAPrivateKey (deprecated 3.0)       | key export
//   RSA | load_der_legacy          | d2i_RSAPrivateKey (deprecated 3.0)                 | key load
//   RSA | load_der_legacy          | i2d_RSAPublicKey (deprecated 3.0)                  | key export
//   RSA | load_der_by_type         | d2i_PrivateKey arg 1 EVP_PKEY_RSA                  | key load (type constant)
//   RSA | load_der_by_type         | d2i_PublicKey arg 1 EVP_PKEY_RSA                   | key load (type constant)
//   RSA | load_decoder_rsa         | OSSL_DECODER_CTX_new_for_pkey arg 4 "RSA"          | key load (keytype string)
//   RSA | load_fromdata            | EVP_PKEY_CTX_new_from_name arg 2 "RSA"             | key load (EVP_PKEY_fromdata from n/e)
//   RSA | load_fromdata            | OSSL_PARAM_BLD_push_BN OSSL_PKEY_PARAM_RSA_N / OSSL_PKEY_PARAM_RSA_E | (RSA param names; values "n" / "e")
//   RSA | extract_rsa              | EVP_PKEY_get1_RSA (deprecated 3.0)                 | key access
//   RSA | extract_rsa              | EVP_PKEY_get0_RSA (deprecated 3.0)                 | key access
//   RSA | wrap_rsa                 | EVP_PKEY_assign_RSA (macro -> EVP_PKEY_assign(pkey, EVP_PKEY_RSA, rsa)) | key wrap
//   RSA | wrap_rsa_set1            | EVP_PKEY_set1_RSA (deprecated 3.0)                 | key wrap
//   RSA | tls_rsa_key_file         | SSL_CTX_use_RSAPrivateKey_file                     | key load for TLS (also SSL_use_RSAPrivateKey_file, SSL_CTX_use_RSAPrivateKey[_ASN1])
// Expected NOT detected:
//   PEM_read_bio_PrivateKey / PEM_read_bio_PUBKEY (load_generic)    | any key type
//   OSSL_DECODER_CTX_new_for_pkey with keytype nullptr (load_generic) | any key type
//   SSL_CTX_use_PrivateKey_file (load_generic)                      | any key type
//   EVP_PKEY_get_bits / EVP_PKEY_get_size                           | generic getters

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cstdio>

RSA* load_pem_private_legacy(BIO* bio)
{
    return PEM_read_bio_RSAPrivateKey(bio, nullptr, nullptr, nullptr);
}

RSA* load_pem_public_legacy(BIO* bio)
{
    return PEM_read_bio_RSA_PUBKEY(bio, nullptr, nullptr, nullptr);
}

RSA* load_pem_pkcs1_public(FILE* fp)
{
    return PEM_read_RSAPublicKey(fp, nullptr, nullptr, nullptr);
}

int write_pem_private_legacy(BIO* bio, RSA* rsa)
{
    return PEM_write_bio_RSAPrivateKey(bio, rsa, nullptr, nullptr, 0, nullptr, nullptr);
}

int load_der_legacy(const unsigned char* der, long len, unsigned char** out)
{
    const unsigned char* p = der;
    RSA* rsa = d2i_RSAPrivateKey(nullptr, &p, len);
    int n = i2d_RSAPublicKey(rsa, out);
    RSA_free(rsa);
    return n;
}

EVP_PKEY* load_der_by_type(const unsigned char* priv_der, long priv_len, const unsigned char* pub_der, long pub_len)
{
    const unsigned char* p = priv_der;
    EVP_PKEY* priv = d2i_PrivateKey(EVP_PKEY_RSA, nullptr, &p, priv_len);
    const unsigned char* q = pub_der;
    EVP_PKEY* pub = d2i_PublicKey(EVP_PKEY_RSA, nullptr, &q, pub_len);
    EVP_PKEY_free(pub);
    return priv;
}

EVP_PKEY* load_decoder_rsa(const unsigned char* data, size_t len)
{
    EVP_PKEY* pkey = nullptr;
    OSSL_DECODER_CTX* dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "PEM", nullptr, "RSA", EVP_PKEY_KEYPAIR, nullptr, nullptr);
    OSSL_DECODER_from_data(dctx, &data, &len);
    OSSL_DECODER_CTX_free(dctx);
    return pkey;
}

EVP_PKEY* load_fromdata(const BIGNUM* n, const BIGNUM* e)
{
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n);
    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e);
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_fromdata_init(ctx);
    EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    return pkey;
}

int extract_rsa(EVP_PKEY* pkey)
{
    RSA* owned = EVP_PKEY_get1_RSA(pkey);
    const RSA* borrowed = EVP_PKEY_get0_RSA(pkey);
    int bits = RSA_bits(borrowed);
    RSA_free(owned);
    return bits;
}

EVP_PKEY* wrap_rsa(RSA* rsa)
{
    EVP_PKEY* pkey = EVP_PKEY_new();
    EVP_PKEY_assign_RSA(pkey, rsa);
    return pkey;
}

EVP_PKEY* wrap_rsa_set1(RSA* rsa)
{
    EVP_PKEY* pkey = EVP_PKEY_new();
    EVP_PKEY_set1_RSA(pkey, rsa);
    return pkey;
}

int tls_rsa_key_file(SSL_CTX* ctx, const char* path)
{
    return SSL_CTX_use_RSAPrivateKey_file(ctx, path, SSL_FILETYPE_PEM);
}

EVP_PKEY* load_generic(BIO* bio, SSL_CTX* ctx, const char* path, const unsigned char* data, size_t len)
{
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    EVP_PKEY* pub = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    EVP_PKEY* decoded = nullptr;
    OSSL_DECODER_CTX* dctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER", nullptr, nullptr, EVP_PKEY_KEYPAIR, nullptr, nullptr);
    OSSL_DECODER_from_data(dctx, &data, &len);
    OSSL_DECODER_CTX_free(dctx);
    SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM);
    int bits = EVP_PKEY_get_bits(pkey) + EVP_PKEY_get_size(pub);
    (void)bits;
    EVP_PKEY_free(pub);
    EVP_PKEY_free(decoded);
    return pkey;
}
