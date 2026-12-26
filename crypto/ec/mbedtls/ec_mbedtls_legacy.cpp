// Mbed TLS 3.6 LTS legacy ECDH API (mbedtls/ecdh.h). Removed from the public API in Mbed TLS 4.x / TF-PSA-Crypto 1.x
// (only PSA remains), but this is what most embedded C/C++ code still calls (ESP-IDF 5.x, Zephyr, Arm Mbed).
// ECDH is named by the mbedtls_ecdh_* prefix. The curve is an enum mbedtls_ecp_group_id passed to mbedtls_ecdh_setup
// or mbedtls_ecp_group_load: MBEDTLS_ECP_DP_SECP192R1, _SECP224R1, _SECP256R1, _SECP384R1, _SECP521R1, _BP256R1,
// _BP384R1, _BP512R1, _CURVE25519, _SECP192K1, _SECP224K1, _SECP256K1, _CURVE448.
// Expected EncryptionAlgorithm usages:
//   EC | ecdh_context_p256         | mbedtls_ecdh_setup MBEDTLS_ECP_DP_SECP256R1 (+ init/make_public/read_public/calc_secret) | Curve=SECP256R1 (-> P-256)
//   EC | ecdh_x25519_raw           | mbedtls_ecdh_gen_public / mbedtls_ecdh_compute_shared (+ mbedtls_ecp_group_load MBEDTLS_ECP_DP_CURVE25519) | Curve=CURVE25519 (-> X25519)
//   EC | ecdh_server_params        | mbedtls_ecdh_make_params / mbedtls_ecdh_read_params | Curve=BP256R1 (-> brainpoolP256r1)
//   EC | ecdh_from_pk              | mbedtls_ecdh_get_params                             | Curve not visible (pk from caller)
//   EC | ecdh_only_pk_type         | mbedtls_pk_info_from_type MBEDTLS_PK_ECKEY_DH       | ECDH-only key type; Curve=SECP384R1 via mbedtls_ecp_gen_key (itself an EC keygen usage now)
//   EC | ecdh_capable              | mbedtls_ecdh_can_do MBEDTLS_ECP_DP_CURVE448         | Curve=CURVE448 (-> X448); capability probe, optional
// Expected NOT detected:
//   mbedtls_ecp_group_load alone                                        | curve object, no key created (mbedtls_ecp_gen_key IS EC: see ecdsa_mbedtls_legacy.cpp)
//   mbedtls_ctr_drbg_random / mbedtls_entropy_func                      | RNG plumbing

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/pk.h>

#include <vector>

std::vector<unsigned char> ecdh_context_p256(mbedtls_ctr_drbg_context* drbg, const unsigned char* peer,
                                             size_t peer_len) {
    mbedtls_ecdh_context ctx;
    mbedtls_ecdh_init(&ctx);
    mbedtls_ecdh_setup(&ctx, MBEDTLS_ECP_DP_SECP256R1);
    unsigned char own_public[65];
    size_t own_len = 0;
    mbedtls_ecdh_make_public(&ctx, &own_len, own_public, sizeof(own_public), mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecdh_read_public(&ctx, peer, peer_len);
    std::vector<unsigned char> secret(32);
    size_t secret_len = 0;
    mbedtls_ecdh_calc_secret(&ctx, &secret_len, secret.data(), secret.size(), mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecdh_free(&ctx);
    return secret;
}

int ecdh_x25519_raw(mbedtls_ctr_drbg_context* drbg, const mbedtls_ecp_point* peer, mbedtls_mpi* shared) {
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&q);
    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    mbedtls_ecdh_gen_public(&grp, &d, &q, mbedtls_ctr_drbg_random, drbg);
    const int rc = mbedtls_ecdh_compute_shared(&grp, shared, peer, &d, mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecp_point_free(&q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int ecdh_server_params(mbedtls_ecdh_context* server, mbedtls_ecdh_context* client, mbedtls_ctr_drbg_context* drbg) {
    mbedtls_ecdh_setup(server, MBEDTLS_ECP_DP_BP256R1);
    unsigned char buf[256];
    size_t len = 0;
    mbedtls_ecdh_make_params(server, &len, buf, sizeof(buf), mbedtls_ctr_drbg_random, drbg);
    const unsigned char* p = buf;
    return mbedtls_ecdh_read_params(client, &p, buf + len);
}

int ecdh_from_pk(mbedtls_ecdh_context* ctx, const mbedtls_pk_context* own, const mbedtls_pk_context* peer) {
    mbedtls_ecdh_get_params(ctx, mbedtls_pk_ec(*own), MBEDTLS_ECDH_OURS);
    return mbedtls_ecdh_get_params(ctx, mbedtls_pk_ec(*peer), MBEDTLS_ECDH_THEIRS);
}

int ecdh_only_pk_type(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg) {
    mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY_DH));
    return mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP384R1, mbedtls_pk_ec(*pk), mbedtls_ctr_drbg_random, drbg);
}

bool ecdh_capable() {
    return mbedtls_ecdh_can_do(MBEDTLS_ECP_DP_CURVE448) != 0;
}
