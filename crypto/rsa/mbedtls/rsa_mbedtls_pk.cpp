// Mbed TLS 3.6 generic PK layer (mbedtls/pk.h). mbedtls_pk_* functions are algorithm-agnostic (RSA, ECKEY, ECDSA,
// opaque PSA keys). RSA is named by the key-type enum argument MBEDTLS_PK_RSA / MBEDTLS_PK_RSASSA_PSS (to
// mbedtls_pk_info_from_type, mbedtls_pk_sign_ext, mbedtls_pk_verify_ext), by the RSA accessor mbedtls_pk_rsa(pk) and the
// mbedtls_pk_rsassa_pss_options struct, or by mbedtls_rsa_* calls on that accessor.
// Expected EncryptionAlgorithm usages:
//   RSA | pk_gen                   | mbedtls_pk_info_from_type arg 1 MBEDTLS_PK_RSA  | CryptoFunction=keygen
//   RSA | pk_gen                   | mbedtls_pk_rsa + mbedtls_rsa_gen_key            | CryptoFunction=keygen KeyLength=3072
//   RSA | pk_parse_then_oaep       | mbedtls_pk_rsa + mbedtls_rsa_set_padding MBEDTLS_RSA_PKCS_V21 MBEDTLS_MD_SHA256 | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding (mbedtls_pk_encrypt is generic; RSA from the accessor)
// Expected DigitalSignature usages:
//   RSA | pk_sign_pss              | mbedtls_pk_sign_ext arg 1 MBEDTLS_PK_RSASSA_PSS arg 3 MBEDTLS_MD_SHA256 | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | pk_verify_pss            | mbedtls_pk_verify_ext arg 1 MBEDTLS_PK_RSASSA_PSS + mbedtls_pk_rsassa_pss_options | CryptoFunction=verify Padding=PSS SignatureSpec=SHA384withRSA/PSS
//   RSA | pk_sign_pkcs1            | mbedtls_pk_sign_ext arg 1 MBEDTLS_PK_RSA arg 3 MBEDTLS_MD_SHA256 | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
// Expected NOT detected:
//   mbedtls_pk_parse_key / mbedtls_pk_parse_public_key / mbedtls_pk_parse_keyfile | any key type
//   mbedtls_pk_sign / mbedtls_pk_verify / mbedtls_pk_encrypt / mbedtls_pk_decrypt alone (pk_generic) | key type unknown
//   mbedtls_pk_can_do(&pk, MBEDTLS_PK_RSA) / mbedtls_pk_get_type(&pk) == MBEDTLS_PK_RSA (pk_generic) | type tests, not uses

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>

#include <vector>

using Bytes = std::vector<unsigned char>;

int pk_gen(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg)
{
    mbedtls_pk_init(pk);
    mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
    return mbedtls_rsa_gen_key(mbedtls_pk_rsa(*pk), mbedtls_ctr_drbg_random, drbg, 3072, 65537);
}

Bytes pk_parse_then_oaep(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg, const Bytes& der, const Bytes& in)
{
    mbedtls_pk_parse_public_key(pk, der.data(), der.size());
    mbedtls_rsa_set_padding(mbedtls_pk_rsa(*pk), MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
    Bytes out(512);
    size_t olen = 0;
    mbedtls_pk_encrypt(pk, in.data(), in.size(), out.data(), &olen, out.size(), mbedtls_ctr_drbg_random, drbg);
    out.resize(olen);
    return out;
}

Bytes pk_sign_pss(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg, const Bytes& hash)
{
    Bytes sig(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    mbedtls_pk_sign_ext(MBEDTLS_PK_RSASSA_PSS, pk, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(),
                        &sig_len, mbedtls_ctr_drbg_random, drbg);
    sig.resize(sig_len);
    return sig;
}

bool pk_verify_pss(mbedtls_pk_context* pk, const Bytes& hash, const Bytes& sig)
{
    mbedtls_pk_rsassa_pss_options opts{};
    opts.mgf1_hash_id = MBEDTLS_MD_SHA384;
    opts.expected_salt_len = MBEDTLS_RSA_SALT_LEN_ANY;
    return mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &opts, pk, MBEDTLS_MD_SHA384, hash.data(), hash.size(), sig.data(),
                                 sig.size()) == 0;
}

Bytes pk_sign_pkcs1(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg, const Bytes& hash)
{
    Bytes sig(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    mbedtls_pk_sign_ext(MBEDTLS_PK_RSA, pk, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(), &sig_len,
                        mbedtls_ctr_drbg_random, drbg);
    sig.resize(sig_len);
    return sig;
}

bool pk_generic(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg, const Bytes& der, const Bytes& hash)
{
    mbedtls_pk_parse_key(pk, der.data(), der.size(), nullptr, 0, mbedtls_ctr_drbg_random, drbg);
    Bytes sig(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    mbedtls_pk_sign(pk, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(), &sig_len,
                    mbedtls_ctr_drbg_random, drbg);
    return mbedtls_pk_can_do(pk, MBEDTLS_PK_RSA) == 1 || mbedtls_pk_get_type(pk) == MBEDTLS_PK_RSA;
}
