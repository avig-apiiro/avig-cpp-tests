// Mbed TLS 3.6 LTS legacy DHM module (mbedtls/dhm.h). Every function is mbedtls_dhm_*, the context type is
// mbedtls_dhm_context, and the standard groups are byte-array macros MBEDTLS_DHM_RFC3526_MODP_{2048,3072,4096}_{P,G}_BIN
// and MBEDTLS_DHM_RFC7919_FFDHE{2048,3072,4096,6144,8192}_{P,G}_BIN (the number is the KeyLength).
// The module is REMOVED in Mbed TLS 4.x / TF-PSA-Crypto 1.x (no dhm.h): there FFDH exists only through PSA
// (see dh_mbedtls_psa.cpp).
// Expected EncryptionAlgorithm usages:
//   DH | server_params      | mbedtls_dhm_init                               | CryptoFunction=keygen
//   DH | server_params      | MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN            | KeyLength=2048 (macro name)
//   DH | server_params      | mbedtls_dhm_set_group                          | (sets P, G)
//   DH | server_params      | mbedtls_dhm_make_params                        | CryptoFunction=keygen
//   DH | client_public      | mbedtls_dhm_read_params / mbedtls_dhm_make_public | CryptoFunction=keygen
//   DH | shared_secret      | mbedtls_dhm_read_public / mbedtls_dhm_calc_secret | CryptoFunction=keyagree
//   DH | modp_group         | MBEDTLS_DHM_RFC3526_MODP_3072_P_BIN            | KeyLength=3072
//   DH | load_params_file   | mbedtls_dhm_parse_dhmfile                      | (loads DH params)
//   DH | load_params_pem    | mbedtls_dhm_parse_dhm                          | (loads DH params)
//   DH | owned_context      | mbedtls_dhm_context in std::unique_ptr with mbedtls_dhm_free deleter | (type naming DH)
// Expected NOT detected:
//   mbedtls_dhm_get_len / mbedtls_dhm_get_bitlen / mbedtls_dhm_free | accessors (optional)
//   mbedtls_mpi_* / mbedtls_ctr_drbg_random                            | generic

#include <mbedtls/bignum.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/dhm.h>

#include <memory>
#include <vector>

namespace
{
struct DhmDeleter
{
    void operator()(mbedtls_dhm_context* ctx) const
    {
        mbedtls_dhm_free(ctx);
        delete ctx;
    }
};
using DhmPtr = std::unique_ptr<mbedtls_dhm_context, DhmDeleter>;

int set_group(mbedtls_dhm_context* dhm, const unsigned char* p, size_t pLen, const unsigned char* g, size_t gLen)
{
    mbedtls_mpi P, G;
    mbedtls_mpi_init(&P);
    mbedtls_mpi_init(&G);
    int rc = mbedtls_mpi_read_binary(&P, p, pLen);
    if (rc == 0)
    {
        rc = mbedtls_mpi_read_binary(&G, g, gLen);
    }
    if (rc == 0)
    {
        rc = mbedtls_dhm_set_group(dhm, &P, &G);
    }
    mbedtls_mpi_free(&P);
    mbedtls_mpi_free(&G);
    return rc;
}
}

std::vector<unsigned char> server_params(mbedtls_dhm_context* dhm, mbedtls_ctr_drbg_context* drbg)
{
    static const unsigned char p[] = MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN;
    static const unsigned char g[] = MBEDTLS_DHM_RFC7919_FFDHE2048_G_BIN;
    mbedtls_dhm_init(dhm);
    if (set_group(dhm, p, sizeof(p), g, sizeof(g)) != 0)
    {
        return {};
    }
    std::vector<unsigned char> out(2048);
    size_t olen = 0;
    if (mbedtls_dhm_make_params(dhm, static_cast<int>(mbedtls_dhm_get_len(dhm)), out.data(), &olen,
                                mbedtls_ctr_drbg_random, drbg) != 0)
    {
        return {};
    }
    out.resize(olen);
    return out;
}

std::vector<unsigned char> client_public(mbedtls_dhm_context* dhm, unsigned char* params, size_t paramsLen,
                                         mbedtls_ctr_drbg_context* drbg)
{
    unsigned char* cursor = params;
    mbedtls_dhm_init(dhm);
    if (mbedtls_dhm_read_params(dhm, &cursor, params + paramsLen) != 0)
    {
        return {};
    }
    std::vector<unsigned char> pub(mbedtls_dhm_get_len(dhm));
    if (mbedtls_dhm_make_public(dhm, static_cast<int>(pub.size()), pub.data(), pub.size(), mbedtls_ctr_drbg_random,
                                drbg) != 0)
    {
        return {};
    }
    return pub;
}

std::vector<unsigned char> shared_secret(mbedtls_dhm_context* dhm, const unsigned char* peerPublic, size_t peerLen,
                                         mbedtls_ctr_drbg_context* drbg)
{
    if (mbedtls_dhm_read_public(dhm, peerPublic, peerLen) != 0)
    {
        return {};
    }
    std::vector<unsigned char> secret(mbedtls_dhm_get_len(dhm));
    size_t olen = 0;
    if (mbedtls_dhm_calc_secret(dhm, secret.data(), secret.size(), &olen, mbedtls_ctr_drbg_random, drbg) != 0)
    {
        return {};
    }
    secret.resize(olen);
    return secret;
}

int modp_group(mbedtls_dhm_context* dhm)
{
    static const unsigned char p[] = MBEDTLS_DHM_RFC3526_MODP_3072_P_BIN;
    static const unsigned char g[] = MBEDTLS_DHM_RFC3526_MODP_3072_G_BIN;
    mbedtls_dhm_init(dhm);
    return set_group(dhm, p, sizeof(p), g, sizeof(g));
}

int load_params_file(mbedtls_dhm_context* dhm, const char* path)
{
    mbedtls_dhm_init(dhm);
    return mbedtls_dhm_parse_dhmfile(dhm, path);
}

int load_params_pem(mbedtls_dhm_context* dhm, const unsigned char* pem, size_t pemLenWithNul)
{
    mbedtls_dhm_init(dhm);
    return mbedtls_dhm_parse_dhm(dhm, pem, pemLenWithNul);
}

DhmPtr owned_context()
{
    DhmPtr dhm(new mbedtls_dhm_context);
    mbedtls_dhm_init(dhm.get());
    return dhm;
}
