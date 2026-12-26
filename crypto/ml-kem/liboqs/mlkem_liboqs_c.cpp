// liboqs C API (open-quantum-safe/liboqs 0.15 / main) called from C++. Headers install flat under <oqs/...>; most code
// includes the umbrella <oqs/oqs.h>. Two shapes:
//   1. Generic object API: OQS_KEM_new(<name>) then OQS_KEM_keypair / OQS_KEM_encaps / OQS_KEM_decaps on the object.
//      The algorithm is ONLY the string argument of OQS_KEM_new: a macro OQS_KEM_alg_ml_kem_768 (= "ML-KEM-768") or a
//      literal. Names are matched case-SENSITIVELY with strcasecmp? NO: OQS_KEM_new uses strcasecmp, so "ml-kem-768"
//      also works (see RESEARCH.md). ML-KEM names: "ML-KEM-512" "ML-KEM-768" "ML-KEM-1024"; Kyber: "Kyber512"
//      "Kyber768" "Kyber1024" (Kyber still present in liboqs 0.15 main but disabled by default since 0.14).
//   2. Per-algorithm functions: OQS_KEM_ml_kem_768_keypair / _encaps / _decaps (+ _derand, _new), and
//      OQS_KEM_kyber_768_*. The level is in the symbol.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | object_api_roundtrip   | OQS_KEM_new arg 1 OQS_KEM_alg_ml_kem_768   | ParameterSet=ML-KEM-768 (macro, expands to "ML-KEM-768")
//   ML-KEM | object_api_literal     | OQS_KEM_new arg 1 "ML-KEM-1024"            | ParameterSet=ML-KEM-1024
//   ML-KEM | object_api_kyber       | OQS_KEM_new arg 1 OQS_KEM_alg_kyber_512    | ParameterSet=ML-KEM-512 (pre-standard Kyber512)
//   ML-KEM | object_api_kyber_lit   | OQS_KEM_new arg 1 "Kyber768"               | ParameterSet=ML-KEM-768 (pre-standard Kyber768)
//   ML-KEM | is_enabled             | OQS_KEM_alg_is_enabled arg 1 OQS_KEM_alg_ml_kem_512 | ParameterSet=ML-KEM-512 (capability probe; optional)
//   ML-KEM | KemPtr unique_ptr      | OQS_KEM_new arg 1 OQS_KEM_alg_ml_kem_512 inside std::unique_ptr | ParameterSet=ML-KEM-512
//   ML-KEM | direct_768             | OQS_KEM_ml_kem_768_keypair                 | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | direct_768             | OQS_KEM_ml_kem_768_encaps                  | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   ML-KEM | direct_768             | OQS_KEM_ml_kem_768_decaps                  | ParameterSet=ML-KEM-768 CryptoFunction=decapsulate
//   ML-KEM | direct_derand_1024     | OQS_KEM_ml_kem_1024_keypair_derand         | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | direct_derand_1024     | OQS_KEM_ml_kem_1024_encaps_derand          | ParameterSet=ML-KEM-1024 CryptoFunction=encapsulate
//   ML-KEM | direct_new_512         | OQS_KEM_ml_kem_512_new                     | ParameterSet=ML-KEM-512
//   ML-KEM | direct_kyber_1024      | OQS_KEM_kyber_1024_keypair / _encaps / _decaps | ParameterSet=ML-KEM-1024 CryptoFunction=keygen|encapsulate|decapsulate
// Expected NOT detected:
//   OQS_KEM_keypair / OQS_KEM_encaps / OQS_KEM_decaps / OQS_KEM_free | generic: FrodoKEM, HQC, BIKE, McEliece use them too
//   OQS_KEM_ml_kem_768_length_public_key / _length_ciphertext         | size macros only
//   OQS_KEM_alg_identifier / OQS_KEM_alg_count                         | enumeration, no algorithm named

#include <oqs/oqs.h>

#include <memory>
#include <vector>

namespace
{
struct KemDeleter
{
    void operator()(OQS_KEM* kem) const
    {
        OQS_KEM_free(kem);
    }
};
using KemPtr = std::unique_ptr<OQS_KEM, KemDeleter>;

bool run_object(OQS_KEM* kem)
{
    if (kem == nullptr)
    {
        return false;
    }
    std::vector<uint8_t> pk(kem->length_public_key);
    std::vector<uint8_t> sk(kem->length_secret_key);
    std::vector<uint8_t> ct(kem->length_ciphertext);
    std::vector<uint8_t> ssA(kem->length_shared_secret);
    std::vector<uint8_t> ssB(kem->length_shared_secret);
    bool ok = OQS_KEM_keypair(kem, pk.data(), sk.data()) == OQS_SUCCESS;
    ok = ok && OQS_KEM_encaps(kem, ct.data(), ssA.data(), pk.data()) == OQS_SUCCESS;
    ok = ok && OQS_KEM_decaps(kem, ssB.data(), ct.data(), sk.data()) == OQS_SUCCESS;
    OQS_MEM_cleanse(sk.data(), sk.size());
    return ok && ssA == ssB;
}
}

bool object_api_roundtrip()
{
    OQS_KEM* kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    const bool ok = run_object(kem);
    OQS_KEM_free(kem);
    return ok;
}

bool object_api_literal()
{
    OQS_KEM* kem = OQS_KEM_new("ML-KEM-1024");
    const bool ok = run_object(kem);
    OQS_KEM_free(kem);
    return ok;
}

bool object_api_kyber()
{
    KemPtr kem(OQS_KEM_new(OQS_KEM_alg_kyber_512));
    return run_object(kem.get());
}

bool object_api_kyber_lit()
{
    KemPtr kem(OQS_KEM_new("Kyber768"));
    return run_object(kem.get());
}

bool is_enabled()
{
    return OQS_KEM_alg_is_enabled(OQS_KEM_alg_ml_kem_512) == 1;
}

KemPtr make_kem_512()
{
    auto kem = KemPtr(OQS_KEM_new(OQS_KEM_alg_ml_kem_512));
    return kem;
}

bool direct_768()
{
    uint8_t pk[OQS_KEM_ml_kem_768_length_public_key];
    uint8_t sk[OQS_KEM_ml_kem_768_length_secret_key];
    uint8_t ct[OQS_KEM_ml_kem_768_length_ciphertext];
    uint8_t ssA[OQS_KEM_ml_kem_768_length_shared_secret];
    uint8_t ssB[OQS_KEM_ml_kem_768_length_shared_secret];
    if (OQS_KEM_ml_kem_768_keypair(pk, sk) != OQS_SUCCESS)
    {
        return false;
    }
    if (OQS_KEM_ml_kem_768_encaps(ct, ssA, pk) != OQS_SUCCESS)
    {
        return false;
    }
    return OQS_KEM_ml_kem_768_decaps(ssB, ct, sk) == OQS_SUCCESS;
}

bool direct_derand_1024(const uint8_t (&keySeed)[64], const uint8_t (&encSeed)[32])
{
    std::vector<uint8_t> pk(OQS_KEM_ml_kem_1024_length_public_key);
    std::vector<uint8_t> sk(OQS_KEM_ml_kem_1024_length_secret_key);
    std::vector<uint8_t> ct(OQS_KEM_ml_kem_1024_length_ciphertext);
    std::vector<uint8_t> ss(OQS_KEM_ml_kem_1024_length_shared_secret);
    return OQS_KEM_ml_kem_1024_keypair_derand(pk.data(), sk.data(), keySeed) == OQS_SUCCESS &&
           OQS_KEM_ml_kem_1024_encaps_derand(ct.data(), ss.data(), pk.data(), encSeed) == OQS_SUCCESS;
}

bool direct_new_512()
{
    OQS_KEM* kem = OQS_KEM_ml_kem_512_new();
    const bool ok = run_object(kem);
    OQS_KEM_free(kem);
    return ok;
}

bool direct_kyber_1024()
{
    std::vector<uint8_t> pk(OQS_KEM_kyber_1024_length_public_key);
    std::vector<uint8_t> sk(OQS_KEM_kyber_1024_length_secret_key);
    std::vector<uint8_t> ct(OQS_KEM_kyber_1024_length_ciphertext);
    std::vector<uint8_t> ss(OQS_KEM_kyber_1024_length_shared_secret);
    return OQS_KEM_kyber_1024_keypair(pk.data(), sk.data()) == OQS_SUCCESS &&
           OQS_KEM_kyber_1024_encaps(ct.data(), ss.data(), pk.data()) == OQS_SUCCESS &&
           OQS_KEM_kyber_1024_decaps(ss.data(), ct.data(), sk.data()) == OQS_SUCCESS;
}
