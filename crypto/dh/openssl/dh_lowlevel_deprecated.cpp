// OpenSSL low-level DH API (openssl/dh.h). Deprecated since OpenSSL 3.0 (OSSL_DEPRECATEDIN_3_0) but still present in
// OpenSSL 3.x and 4.x, and the only DH API in OpenSSL 1.1.1, LibreSSL and BoringSSL, so it dominates existing code.
// Every function is named DH_*; the DH struct type and helpers like PEM_read_bio_DHparams name DH too.
// BN_get_rfc3526_prime_* (openssl/bn.h, not deprecated) return the RFC 3526 "MODP Diffie-Hellman groups" primes.
// Expected EncryptionAlgorithm usages:
//   DH | generate_params          | DH_new                                       | CryptoFunction=keygen
//   DH | generate_params          | DH_generate_parameters_ex                    | KeyLength=2048 (arg 2) generator DH_GENERATOR_2 (arg 3)
//   DH | generate_params          | DH_check                                     | (DH-only)
//   DH | generate_params_legacy   | DH_generate_parameters                       | KeyLength=1024 (arg 1; deprecated since 0.9.8)
//   DH | agree                    | DH_generate_key                              | CryptoFunction=keygen
//   DH | agree                    | DH_compute_key                               | CryptoFunction=keyagree
//   DH | agree_padded             | DH_compute_key_padded                        | CryptoFunction=keyagree
//   DH | builtin_rfc5114          | DH_get_2048_256                              | KeyLength=2048 (DH_get_1024_160 -> 1024, DH_get_2048_224 -> 2048)
//   DH | builtin_by_nid           | DH_new_by_nid arg 1 NID_ffdhe2048            | KeyLength=2048
//   DH | from_rfc3526_prime       | BN_get_rfc3526_prime_2048                    | KeyLength=2048 (RFC 3526 MODP group prime)
//   DH | from_rfc3526_prime       | DH_set0_pqg                                  | (sets p, g)
//   DH | load_pem                 | PEM_read_bio_DHparams                        | (loads DH params)
//   DH | load_der                 | d2i_DHparams                                 | (loads DH params)
//   DH | wrap_in_evp              | EVP_PKEY_set1_DH                             | (DH key into EVP_PKEY)
//   DH | owned_dh                 | DH_new (inside std::unique_ptr<DH, decltype(&DH_free)>) | CryptoFunction=keygen
//   DH | owned_dh                 | DH_generate_parameters_ex                    | KeyLength=kDhBits (constexpr 3072)
// Expected NOT detected:
//   DH_free / DH_size / DH_bits / DH_get0_key / DH_get0_pqg  | accessors; always next to a detected call (optional, see RESEARCH.md)
//   BN_bin2bn / BN_set_word                                  | generic bignum

#define OPENSSL_SUPPRESS_DEPRECATED

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>

#include <memory>
#include <vector>

namespace
{
constexpr int kDhBits = 3072;
using DhPtr = std::unique_ptr<DH, decltype(&DH_free)>;
}

DH* generate_params()
{
    DH* dh = DH_new();
    if (dh == nullptr)
    {
        return nullptr;
    }
    int codes = 0;
    if (DH_generate_parameters_ex(dh, 2048, DH_GENERATOR_2, nullptr) != 1 || DH_check(dh, &codes) != 1 || codes != 0)
    {
        DH_free(dh);
        return nullptr;
    }
    return dh;
}

DH* generate_params_legacy()
{
    return DH_generate_parameters(1024, DH_GENERATOR_5, nullptr, nullptr);
}

std::vector<unsigned char> agree(DH* own, const BIGNUM* peerPublic)
{
    if (DH_generate_key(own) != 1)
    {
        return {};
    }
    std::vector<unsigned char> secret(DH_size(own));
    int len = DH_compute_key(secret.data(), peerPublic, own);
    if (len < 0)
    {
        return {};
    }
    secret.resize(len);
    return secret;
}

std::vector<unsigned char> agree_padded(DH* own, const BIGNUM* peerPublic)
{
    std::vector<unsigned char> secret(DH_size(own));
    if (DH_compute_key_padded(secret.data(), peerPublic, own) < 0)
    {
        return {};
    }
    return secret;
}

DH* builtin_rfc5114()
{
    return DH_get_2048_256();
}

DH* builtin_by_nid()
{
    return DH_new_by_nid(NID_ffdhe2048);
}

DH* from_rfc3526_prime()
{
    BIGNUM* p = BN_get_rfc3526_prime_2048(nullptr);
    BIGNUM* g = BN_new();
    BN_set_word(g, 2);
    DH* dh = DH_new();
    if (dh == nullptr || DH_set0_pqg(dh, p, nullptr, g) != 1)
    {
        BN_free(p);
        BN_free(g);
        DH_free(dh);
        return nullptr;
    }
    return dh;
}

DH* load_pem(BIO* bio)
{
    return PEM_read_bio_DHparams(bio, nullptr, nullptr, nullptr);
}

DH* load_der(const unsigned char* der, long derLen)
{
    return d2i_DHparams(nullptr, &der, derLen);
}

EVP_PKEY* wrap_in_evp(DH* dh)
{
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (pkey != nullptr && EVP_PKEY_set1_DH(pkey, dh) != 1)
    {
        EVP_PKEY_free(pkey);
        return nullptr;
    }
    return pkey;
}

DhPtr owned_dh()
{
    DhPtr dh(DH_new(), &DH_free);
    if (dh && DH_generate_parameters_ex(dh.get(), kDhBits, DH_GENERATOR_2, nullptr) == 1)
    {
        DH_generate_key(dh.get());
    }
    return dh;
}
