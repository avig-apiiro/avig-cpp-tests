// Mbed TLS 3.6 LTS legacy ECDSA (mbedtls/ecdsa.h) and bare EC key generation (mbedtls/ecp.h, mbedtls/pk.h). Under the
// Go/.NET scope both are EC. In Mbed TLS 4.x / TF-PSA-Crypto 1.x ecdsa.h and ecp.h are private headers
// (drivers/builtin/include/mbedtls/private/), so this file is 3.6 only; see ecdsa_mbedtls_psa.cpp for the PSA API.
// ECDSA is named by the mbedtls_ecdsa_* prefix and the mbedtls_ecdsa_context type. Bare EC keygen is named by
// mbedtls_ecp_gen_key / mbedtls_ecp_gen_keypair and by the pk key types MBEDTLS_PK_ECKEY (generic EC) and
// MBEDTLS_PK_ECDSA. The curve is the mbedtls_ecp_group_id enum (MBEDTLS_ECP_DP_*) passed to mbedtls_ecdsa_genkey (arg 2),
// mbedtls_ecp_gen_key (arg 1) or mbedtls_ecp_group_load (arg 2), as for ECDH.
// Expected EncryptionAlgorithm usages:
//   EC | ecdsa_legacy              | mbedtls_ecdsa_genkey MBEDTLS_ECP_DP_SECP256R1 / mbedtls_ecdsa_write_signature | Curve=SECP256R1 (-> P-256) CryptoFunction=keygen,sign
//   EC | ecdsa_read_signature      | mbedtls_ecdsa_read_signature                        | Curve not visible (context from caller) CryptoFunction=verify
//   EC | ecdsa_raw_group           | mbedtls_ecdsa_sign_det_ext / mbedtls_ecdsa_verify (+ mbedtls_ecp_group_load MBEDTLS_ECP_DP_SECP384R1, mbedtls_ecp_gen_keypair) | Curve=SECP384R1 (-> P-384) CryptoFunction=keygen,sign,verify
//   EC | ecdsa_from_keypair        | mbedtls_ecdsa_from_keypair                          | Curve not visible CryptoFunction=sign
//   EC | bare_ec_key               | mbedtls_pk_info_from_type MBEDTLS_PK_ECKEY / mbedtls_ecp_gen_key MBEDTLS_ECP_DP_SECP384R1 | Curve=SECP384R1 (-> P-384) CryptoFunction=keygen
//   EC | bare_ecp_keypair          | mbedtls_ecp_gen_keypair (+ mbedtls_ecp_group_load MBEDTLS_ECP_DP_BP256R1) | Curve=BP256R1 (-> brainpoolP256r1) CryptoFunction=keygen
//   EC | pk_ecdsa_type             | mbedtls_pk_info_from_type MBEDTLS_PK_ECDSA          | Curve not visible
// Expected NOT detected:
//   mbedtls_pk_sign / mbedtls_pk_verify with a caller pk (pk_sign_generic) | key-type agnostic
//   mbedtls_ecp_group_load alone                                           | curve object, no key created
//   mbedtls_ctr_drbg_random                                                | RNG plumbing

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/pk.h>

#include <cstdint>

int ecdsa_legacy(mbedtls_ctr_drbg_context* drbg, const unsigned char hash[32], unsigned char* sig, size_t* sig_len) {
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, drbg);
    const int rc = mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_SHA256, hash, 32, sig, MBEDTLS_ECDSA_MAX_LEN, sig_len,
                                                 mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecdsa_free(&ctx);
    return rc;
}

int ecdsa_read_signature(mbedtls_ecdsa_context* ctx, const unsigned char hash[32], const unsigned char* sig,
                         size_t sig_len) {
    return mbedtls_ecdsa_read_signature(ctx, hash, 32, sig, sig_len);
}

int ecdsa_raw_group(mbedtls_ctr_drbg_context* drbg, const unsigned char hash[48]) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d, r, s;
    mbedtls_ecp_point q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_ecp_point_init(&q);
    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP384R1);
    mbedtls_ecp_gen_keypair(&grp, &d, &q, mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecdsa_sign_det_ext(&grp, &r, &s, &d, hash, 48, MBEDTLS_MD_SHA384, mbedtls_ctr_drbg_random, drbg);
    const int rc = mbedtls_ecdsa_verify(&grp, hash, 48, &q, &r, &s);
    mbedtls_ecp_point_free(&q);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int ecdsa_from_keypair(const mbedtls_ecp_keypair* keypair, mbedtls_ctr_drbg_context* drbg, const unsigned char hash[32],
                       unsigned char* sig, size_t* sig_len) {
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    mbedtls_ecdsa_from_keypair(&ctx, keypair);
    const int rc = mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_SHA256, hash, 32, sig, MBEDTLS_ECDSA_MAX_LEN, sig_len,
                                                 mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecdsa_free(&ctx);
    return rc;
}

int bare_ec_key(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg) {
    mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    return mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP384R1, mbedtls_pk_ec(*pk), mbedtls_ctr_drbg_random, drbg);
}

int bare_ecp_keypair(mbedtls_ctr_drbg_context* drbg, mbedtls_mpi* d, mbedtls_ecp_point* q) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_BP256R1);
    const int rc = mbedtls_ecp_gen_keypair(&grp, d, q, mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int pk_ecdsa_type(mbedtls_pk_context* pk) {
    return mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECDSA));
}

int pk_sign_generic(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg, const unsigned char hash[32],
                    unsigned char* sig, size_t sig_size, size_t* sig_len) {
    return mbedtls_pk_sign(pk, MBEDTLS_MD_SHA256, hash, 32, sig, sig_size, sig_len, mbedtls_ctr_drbg_random, drbg);
}
