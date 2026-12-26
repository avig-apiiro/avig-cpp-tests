// Mbed TLS 3.6 LTS legacy RSA API (mbedtls/rsa.h). Every function is mbedtls_rsa_*: RSA is in the symbol name.
// Padding is in the function name (rsaes_oaep / rsaes_pkcs1_v15 / rsassa_pss / rsassa_pkcs1_v15) or, for the
// dispatching mbedtls_rsa_pkcs1_* functions, in the context set by mbedtls_rsa_set_padding(ctx, MBEDTLS_RSA_PKCS_V15 |
// MBEDTLS_RSA_PKCS_V21, md) (V21 = OAEP for encryption, PSS for signatures; md is the OAEP/PSS hash).
// Mbed TLS 2.x: mbedtls_rsa_init(&ctx, padding, hash_id) took the padding directly (args 2, 3).
// Mbed TLS 4.x / TF-PSA-Crypto 1.x: mbedtls/rsa.h is private (drivers/builtin/include/mbedtls/private/rsa.h); use PSA.
// Expected EncryptionAlgorithm usages:
//   RSA | gen                      | mbedtls_rsa_init / mbedtls_rsa_gen_key           | CryptoFunction=keygen KeyLength=2048 (gen_key arg 4), exponent arg 5
//   RSA | encrypt_oaep_sha256      | mbedtls_rsa_set_padding arg 2 MBEDTLS_RSA_PKCS_V21 arg 3 MBEDTLS_MD_SHA256 | Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | encrypt_oaep_sha256      | mbedtls_rsa_rsaes_oaep_encrypt                   | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding (OAEP hash = hash_id from mbedtls_rsa_set_padding in the same function)
//   RSA | decrypt_pkcs1            | mbedtls_rsa_rsaes_pkcs1_v15_decrypt              | CryptoFunction=decrypt Padding=PKCS1Padding
//   RSA | encrypt_dispatch_v15     | mbedtls_rsa_pkcs1_encrypt (ctx default V15)      | CryptoFunction=encrypt Padding=PKCS1Padding (context default is PKCS_V15)
//   RSA | raw_ops                  | mbedtls_rsa_public                              | CryptoFunction=encrypt Padding=NoPadding (raw)
//   RSA | raw_ops                  | mbedtls_rsa_private                             | CryptoFunction=decrypt Padding=NoPadding (raw)
//   RSA | import_key               | mbedtls_rsa_import / mbedtls_rsa_complete        | key load
//   RSA | import_key_raw           | mbedtls_rsa_import_raw                          | key load
// Expected DigitalSignature usages:
//   RSA | sign_pss                 | mbedtls_rsa_rsassa_pss_sign arg 4 MBEDTLS_MD_SHA256 | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | verify_pss_ext           | mbedtls_rsa_rsassa_pss_verify_ext arg 2 MBEDTLS_MD_SHA384 | CryptoFunction=verify Padding=PSS SignatureSpec=SHA384withRSA/PSS
//   RSA | sign_pkcs1_v15           | mbedtls_rsa_rsassa_pkcs1_v15_sign arg 4 MBEDTLS_MD_SHA256 | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | verify_pkcs1_v15         | mbedtls_rsa_rsassa_pkcs1_v15_verify arg 2 MBEDTLS_MD_SHA1 | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA1withRSA
//   RSA | sign_dispatch_v21        | mbedtls_rsa_set_padding MBEDTLS_RSA_PKCS_V21 + mbedtls_rsa_pkcs1_sign arg 4 MBEDTLS_MD_SHA512 | CryptoFunction=sign Padding=PSS SignatureSpec=SHA512withRSA/PSS
// Expected NOT detected:
//   mbedtls_ctr_drbg_* / mbedtls_entropy_* / mbedtls_mpi_* | RNG / bignum plumbing
//   mbedtls_rsa_free / mbedtls_rsa_get_len                  | lifecycle/getters (harmless if matched)

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/rsa.h>

#include <cstdint>
#include <vector>

using Bytes = std::vector<unsigned char>;

int gen(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg)
{
    mbedtls_rsa_init(rsa);
    return mbedtls_rsa_gen_key(rsa, mbedtls_ctr_drbg_random, drbg, 2048, 65537);
}

Bytes encrypt_oaep_sha256(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& in)
{
    mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
    Bytes out(mbedtls_rsa_get_len(rsa));
    mbedtls_rsa_rsaes_oaep_encrypt(rsa, mbedtls_ctr_drbg_random, drbg, nullptr, 0, in.size(), in.data(), out.data());
    return out;
}

Bytes decrypt_pkcs1(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& in)
{
    Bytes out(mbedtls_rsa_get_len(rsa));
    size_t olen = 0;
    mbedtls_rsa_rsaes_pkcs1_v15_decrypt(rsa, mbedtls_ctr_drbg_random, drbg, &olen, in.data(), out.data(), out.size());
    out.resize(olen);
    return out;
}

Bytes encrypt_dispatch_v15(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& in)
{
    Bytes out(mbedtls_rsa_get_len(rsa));
    mbedtls_rsa_pkcs1_encrypt(rsa, mbedtls_ctr_drbg_random, drbg, in.size(), in.data(), out.data());
    return out;
}

Bytes raw_ops(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& block)
{
    Bytes tmp(mbedtls_rsa_get_len(rsa));
    Bytes out(mbedtls_rsa_get_len(rsa));
    mbedtls_rsa_public(rsa, block.data(), tmp.data());
    mbedtls_rsa_private(rsa, mbedtls_ctr_drbg_random, drbg, tmp.data(), out.data());
    return out;
}

int import_key(mbedtls_rsa_context* rsa, const mbedtls_mpi* n, const mbedtls_mpi* e)
{
    mbedtls_rsa_init(rsa);
    mbedtls_rsa_import(rsa, n, nullptr, nullptr, nullptr, e);
    return mbedtls_rsa_complete(rsa);
}

int import_key_raw(mbedtls_rsa_context* rsa, const Bytes& n, const Bytes& e)
{
    mbedtls_rsa_init(rsa);
    mbedtls_rsa_import_raw(rsa, n.data(), n.size(), nullptr, 0, nullptr, 0, nullptr, 0, e.data(), e.size());
    return mbedtls_rsa_complete(rsa);
}

Bytes sign_pss(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& hash)
{
    Bytes sig(mbedtls_rsa_get_len(rsa));
    mbedtls_rsa_rsassa_pss_sign(rsa, mbedtls_ctr_drbg_random, drbg, MBEDTLS_MD_SHA256, static_cast<unsigned>(hash.size()),
                                hash.data(), sig.data());
    return sig;
}

bool verify_pss_ext(mbedtls_rsa_context* rsa, const Bytes& hash, const Bytes& sig)
{
    return mbedtls_rsa_rsassa_pss_verify_ext(rsa, MBEDTLS_MD_SHA384, static_cast<unsigned>(hash.size()), hash.data(),
                                             MBEDTLS_MD_SHA384, MBEDTLS_RSA_SALT_LEN_ANY, sig.data()) == 0;
}

Bytes sign_pkcs1_v15(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& hash)
{
    Bytes sig(mbedtls_rsa_get_len(rsa));
    mbedtls_rsa_rsassa_pkcs1_v15_sign(rsa, mbedtls_ctr_drbg_random, drbg, MBEDTLS_MD_SHA256,
                                      static_cast<unsigned>(hash.size()), hash.data(), sig.data());
    return sig;
}

bool verify_pkcs1_v15(mbedtls_rsa_context* rsa, const Bytes& hash, const Bytes& sig)
{
    return mbedtls_rsa_rsassa_pkcs1_v15_verify(rsa, MBEDTLS_MD_SHA1, static_cast<unsigned>(hash.size()), hash.data(),
                                               sig.data()) == 0;
}

Bytes sign_dispatch_v21(mbedtls_rsa_context* rsa, mbedtls_ctr_drbg_context* drbg, const Bytes& hash)
{
    mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA512);
    Bytes sig(mbedtls_rsa_get_len(rsa));
    mbedtls_rsa_pkcs1_sign(rsa, mbedtls_ctr_drbg_random, drbg, MBEDTLS_MD_SHA512, static_cast<unsigned>(hash.size()),
                           hash.data(), sig.data());
    return sig;
}
