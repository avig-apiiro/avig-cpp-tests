// Botan 3.0 - 3.7 TLS 1.3: Kyber round-3 hybrid groups (removed in 3.8). Botan 3.6 and 3.7 also have
// HYBRID_X25519_ML_KEM_768 / HYBRID_SECP256R1_ML_KEM_768, so code of that era may mix both.
// Enum (Botan::TLS::Group_Params_Code, via Group_Params): HYBRID_X25519_KYBER_512_R3_CLOUDFLARE,
// HYBRID_X25519_KYBER_512_R3_OQS, HYBRID_X25519_KYBER_768_R3_OQS, HYBRID_X448_KYBER_768_R3_OQS,
// HYBRID_SECP256R1_KYBER_512_R3_OQS, HYBRID_SECP256R1_KYBER_768_R3_OQS, HYBRID_SECP384R1_KYBER_768_R3_OQS,
// HYBRID_SECP521R1_KYBER_1024_R3_OQS. Strings: "x25519/Kyber-512-r3/cloudflare", "x25519/Kyber-512-r3",
// "x25519/Kyber-768-r3", "x448/Kyber-768-r3", "secp256r1/Kyber-512-r3", "secp256r1/Kyber-768-r3",
// "secp384r1/Kyber-768-r3", "secp521r1/Kyber-1024-r3".
// Checked against Botan 3.6.0 tls_algos.h/.cpp; does NOT compile against Botan 3.8+.
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | KyberPolicy::key_exchange_groups | Botan::TLS::Group_Params::HYBRID_X25519_KYBER_768_R3_OQS  | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | KyberPolicy::key_exchange_groups | Botan::TLS::Group_Params::HYBRID_X25519_KYBER_512_R3_CLOUDFLARE | ParameterSet=ML-KEM-512
//   Hybrid-ML-KEM | legacy_text_policy               | Botan::TLS::Text_Policy ctor "key_exchange_groups = x25519/Kyber-768-r3 x25519/ML-KEM-768" | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   Botan::TLS::Group_Params::X25519 | classical

#include <botan/tls_algos.h>
#include <botan/tls_policy.h>

#include <vector>

class KyberPolicy final : public Botan::TLS::Policy
{
public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override
    {
        return {Botan::TLS::Group_Params::HYBRID_X25519_KYBER_768_R3_OQS,
                Botan::TLS::Group_Params::HYBRID_X25519_KYBER_512_R3_CLOUDFLARE,
                Botan::TLS::Group_Params::X25519};
    }
};

Botan::TLS::Text_Policy legacy_text_policy()
{
    return Botan::TLS::Text_Policy("key_exchange_groups = x25519/Kyber-768-r3 x25519/ML-KEM-768\n");
}
