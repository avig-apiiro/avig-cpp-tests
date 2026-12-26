// PSA Crypto API (psa/crypto.h) finite-field DH, in Mbed TLS 3.6 and in Mbed TLS 4.x / TF-PSA-Crypto 1.x (the only FFDH
// API left there). DH is named by macros, not functions:
//   key type  PSA_KEY_TYPE_DH_KEY_PAIR(PSA_DH_FAMILY_RFC7919) / PSA_KEY_TYPE_DH_PUBLIC_KEY(PSA_DH_FAMILY_RFC7919)
//   algorithm PSA_ALG_FFDH, alone or wrapped: PSA_ALG_KEY_AGREEMENT(PSA_ALG_FFDH, PSA_ALG_HKDF(...))
// PSA_DH_FAMILY_RFC7919 is the only DH family; KeyLength is the psa_set_key_bits argument (2048..8192).
// psa_raw_key_agreement / psa_key_derivation_key_agreement / psa_key_agreement / psa_generate_key are GENERIC (ECDH too).
// Expected EncryptionAlgorithm usages:
//   DH | generate_ffdhe_key      | PSA_KEY_TYPE_DH_KEY_PAIR(PSA_DH_FAMILY_RFC7919)   | CryptoFunction=keygen KeyLength=3072 (psa_set_key_bits arg 2)
//   DH | generate_ffdhe_key      | PSA_ALG_FFDH (psa_set_key_algorithm)               | CryptoFunction=keyagree
//   DH | raw_agree               | psa_raw_key_agreement arg 1 PSA_ALG_FFDH           | CryptoFunction=keyagree
//   DH | agree_into_hkdf         | PSA_ALG_KEY_AGREEMENT(PSA_ALG_FFDH, PSA_ALG_HKDF(PSA_ALG_SHA_256)) | CryptoFunction=keyagree
//   DH | import_peer_public      | PSA_KEY_TYPE_DH_PUBLIC_KEY(PSA_DH_FAMILY_RFC7919) | KeyLength=kFfdheBits (constexpr 2048)
// Expected NOT detected:
//   psa_generate_key / psa_import_key / psa_key_derivation_* / psa_destroy_key | generic
//   PSA_ALG_HKDF / PSA_ALG_SHA_256                                            | the KDF/hash, not DH

#include <psa/crypto.h>

#include <cstddef>
#include <cstdint>

namespace
{
constexpr size_t kFfdheBits = 2048;
}

psa_status_t generate_ffdhe_key(mbedtls_svc_key_id_t* key)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_DH_KEY_PAIR(PSA_DH_FAMILY_RFC7919));
    psa_set_key_bits(&attributes, 3072);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_FFDH);
    return psa_generate_key(&attributes, key);
}

psa_status_t raw_agree(mbedtls_svc_key_id_t own, const uint8_t* peer, size_t peerLen, uint8_t* out, size_t outSize,
                       size_t* outLen)
{
    return psa_raw_key_agreement(PSA_ALG_FFDH, own, peer, peerLen, out, outSize, outLen);
}

psa_status_t agree_into_hkdf(mbedtls_svc_key_id_t own, const uint8_t* peer, size_t peerLen, uint8_t* out,
                             size_t outLen)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t status = psa_key_derivation_setup(&op, PSA_ALG_KEY_AGREEMENT(PSA_ALG_FFDH, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
    if (status == PSA_SUCCESS)
    {
        status = psa_key_derivation_key_agreement(&op, PSA_KEY_DERIVATION_INPUT_SECRET, own, peer, peerLen);
    }
    if (status == PSA_SUCCESS)
    {
        status = psa_key_derivation_output_bytes(&op, out, outLen);
    }
    psa_key_derivation_abort(&op);
    return status;
}

psa_status_t import_peer_public(const uint8_t* data, size_t len, mbedtls_svc_key_id_t* key)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_DH_PUBLIC_KEY(PSA_DH_FAMILY_RFC7919));
    psa_set_key_bits(&attributes, kFfdheBits);
    return psa_import_key(&attributes, data, len, key);
}
