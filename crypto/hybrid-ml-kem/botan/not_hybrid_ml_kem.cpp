// Botan 3.8+: false-positive traps for Hybrid-ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none with Hybrid-ML-KEM)
// Expected NOT detected:
//   Botan::TLS::Group_Params::ML_KEM_768 / "ML-KEM-1024"                   | pure ML-KEM TLS groups (ML-KEM label)
//   Botan::TLS::Group_Params::HYBRID_X25519_eFRODOKEM_640_AES_OQS / "x25519/eFrodoKEM-640-AES" | FrodoKEM hybrid, not ML-KEM
//   Botan::create_private_key("ML-KEM", rng, "ML-KEM-768")                  | pure ML-KEM key (ML-KEM label)
//   Botan::TLS::Group_Params::X25519                                       | plain X25519 (EC label)
//   Group_Params::is_pqc_hybrid() / is_pqc_hybrid_ml_kem()                 | inspection of a negotiated group
//   Botan::TLS::Policy{} default                                           | hybrids are the default, not named in code

#include <botan/auto_rng.h>
#include <botan/pk_algs.h>
#include <botan/pk_keys.h>
#include <botan/tls_algos.h>
#include <botan/tls_policy.h>

#include <memory>
#include <vector>

class PureMlKemPolicy final : public Botan::TLS::Policy
{
public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override
    {
        return {Botan::TLS::Group_Params::ML_KEM_768, Botan::TLS::Group_Params::X25519};
    }
};

class FrodoHybridPolicy final : public Botan::TLS::Policy
{
public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override
    {
        return {Botan::TLS::Group_Params::HYBRID_X25519_eFRODOKEM_640_AES_OQS};
    }
};

Botan::TLS::Text_Policy non_mlkem_hybrid_text()
{
    return Botan::TLS::Text_Policy("key_exchange_groups = ML-KEM-1024 x25519/eFrodoKEM-640-AES\n");
}

std::unique_ptr<Botan::Private_Key> pure_mlkem_key()
{
    Botan::AutoSeeded_RNG rng;
    return Botan::create_private_key("ML-KEM", rng, "ML-KEM-768");
}

bool negotiated_is_hybrid(Botan::TLS::Group_Params group)
{
    return group.is_pqc_hybrid_ml_kem() || group.is_pqc_hybrid();
}

Botan::TLS::Policy default_policy()
{
    return Botan::TLS::Policy();
}
