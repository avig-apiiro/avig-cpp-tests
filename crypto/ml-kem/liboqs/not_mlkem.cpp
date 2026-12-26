// liboqs C API: false-positive traps for ML-KEM. Other KEMs share the same generic OQS_KEM_* functions, and ML-DSA
// shares the "ML-" prefix.
// Expected EncryptionAlgorithm usages:
//   (none for ML-KEM)
// Expected NOT detected:
//   OQS_KEM_new arg 1 OQS_KEM_alg_frodokem_640_aes ("FrodoKEM-640-AES") | FrodoKEM, a different lattice KEM
//   OQS_KEM_new arg 1 "HQC-1"                                          | HQC (code-based KEM)
//   OQS_KEM_new arg 1 OQS_KEM_alg_bike_l1                              | BIKE
//   OQS_KEM_new arg 1 "Classic-McEliece-348864"                        | Classic McEliece
//   OQS_KEM_new arg 1 OQS_KEM_alg_ntruprime_sntrup761                  | sntrup761 (used in OpenSSH hybrids)
//   OQS_SIG_new arg 1 OQS_SIG_alg_ml_dsa_65 ("ML-DSA-65")              | ML-DSA signature
//   OQS_KEM_keypair / OQS_KEM_encaps / OQS_KEM_decaps                   | generic
//   OQS_KEM_alg_identifier loop                                          | runtime enumeration

#include <oqs/oqs.h>

#include <cstring>
#include <vector>

namespace
{
bool keypair_only(OQS_KEM* kem)
{
    if (kem == nullptr)
    {
        return false;
    }
    std::vector<uint8_t> pk(kem->length_public_key);
    std::vector<uint8_t> sk(kem->length_secret_key);
    const bool ok = OQS_KEM_keypair(kem, pk.data(), sk.data()) == OQS_SUCCESS;
    OQS_KEM_free(kem);
    return ok;
}
}

bool frodo()
{
    return keypair_only(OQS_KEM_new(OQS_KEM_alg_frodokem_640_aes));
}

bool hqc()
{
    return keypair_only(OQS_KEM_new("HQC-1"));
}

bool bike()
{
    return keypair_only(OQS_KEM_new(OQS_KEM_alg_bike_l1));
}

bool mceliece()
{
    return keypair_only(OQS_KEM_new("Classic-McEliece-348864"));
}

bool sntrup()
{
    return keypair_only(OQS_KEM_new(OQS_KEM_alg_ntruprime_sntrup761));
}

bool mldsa_sign(const uint8_t* msg, size_t len)
{
    OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (sig == nullptr)
    {
        return false;
    }
    std::vector<uint8_t> pk(sig->length_public_key);
    std::vector<uint8_t> sk(sig->length_secret_key);
    std::vector<uint8_t> signature(sig->length_signature);
    size_t sigLen = 0;
    const bool ok = OQS_SIG_keypair(sig, pk.data(), sk.data()) == OQS_SUCCESS &&
                    OQS_SIG_sign(sig, signature.data(), &sigLen, msg, len, sk.data()) == OQS_SUCCESS;
    OQS_SIG_free(sig);
    return ok;
}

int count_enabled()
{
    int enabled = 0;
    for (int i = 0; i < OQS_KEM_alg_count(); i++)
    {
        if (OQS_KEM_alg_is_enabled(OQS_KEM_alg_identifier(static_cast<size_t>(i))))
        {
            enabled++;
        }
    }
    return enabled;
}
