// BoringSSL DH (include/openssl/dh.h). Same low-level DH_* API as OpenSSL 1.1 minus DH_new_by_nid / DH_get_2048_256,
// plus BoringSSL-only helpers: DH_get_rfc7919_2048 (the only ffdhe group exposed) and DH_compute_key_hashed.
// BoringSSL has no EVP_PKEY_CTX_set_dh_paramgen_* / EVP_PKEY_CTX_set_dh_nid / OSSL_PARAM / EVP_PKEY_CTX_new_from_name.
// Build this file against BoringSSL headers, not OpenSSL.
// Expected EncryptionAlgorithm usages:
//   DH | rfc7919_agree       | DH_get_rfc7919_2048            | KeyLength=2048 (ffdhe2048)
//   DH | rfc7919_agree       | DH_generate_key                | CryptoFunction=keygen
//   DH | rfc7919_agree       | DH_compute_key_padded          | CryptoFunction=keyagree
//   DH | hashed_agree        | DH_compute_key_hashed          | CryptoFunction=keyagree (secret hashed with arg 4 EVP_MD)
//   DH | rfc3526_params      | BN_get_rfc3526_prime_3072      | KeyLength=3072
//   DH | rfc3526_params      | DH_new / DH_set0_pqg           | CryptoFunction=keygen
//   DH | parse_params        | DH_parse_parameters            | (BoringSSL CBS parser for DH params)
// Expected NOT detected:
//   CBS_init / BN_new / BN_set_word | generic

#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/dh.h>
#include <openssl/digest.h>

#include <vector>

std::vector<uint8_t> rfc7919_agree(const BIGNUM* peerPublic)
{
    DH* dh = DH_get_rfc7919_2048();
    std::vector<uint8_t> secret;
    if (dh != nullptr && DH_generate_key(dh))
    {
        secret.resize(DH_size(dh));
        if (DH_compute_key_padded(secret.data(), peerPublic, dh) < 0)
        {
            secret.clear();
        }
    }
    DH_free(dh);
    return secret;
}

std::vector<uint8_t> hashed_agree(DH* dh, const BIGNUM* peerPublic)
{
    std::vector<uint8_t> out(EVP_MD_size(EVP_sha256()));
    size_t outLen = 0;
    if (!DH_compute_key_hashed(dh, out.data(), &outLen, out.size(), peerPublic, EVP_sha256()))
    {
        return {};
    }
    out.resize(outLen);
    return out;
}

DH* rfc3526_params()
{
    BIGNUM* p = BN_get_rfc3526_prime_3072(nullptr);
    BIGNUM* g = BN_new();
    BN_set_word(g, 2);
    DH* dh = DH_new();
    if (dh == nullptr || !DH_set0_pqg(dh, p, nullptr, g))
    {
        BN_free(p);
        BN_free(g);
        DH_free(dh);
        return nullptr;
    }
    return dh;
}

DH* parse_params(const uint8_t* der, size_t derLen)
{
    CBS cbs;
    CBS_init(&cbs, der, derLen);
    return DH_parse_parameters(&cbs);
}
