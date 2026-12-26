// Botan 3.8+ TLS 1.3: hybrid ML-KEM groups. Botan has no stand-alone hybrid KEM or X-Wing API; hybrids exist only as
// TLS groups. Three shapes: (1) a Botan::TLS::Policy subclass overriding key_exchange_groups() /
// key_exchange_groups_to_offer() that returns Group_Params values; (2) Botan::TLS::Group_Params::from_string with
// the Botan group name; (3) Botan::TLS::Text_Policy text with a "key_exchange_groups" line.
// Enum: Botan::TLS::Group_Params_Code::HYBRID_X25519_ML_KEM_768 / HYBRID_SECP256R1_ML_KEM_768 /
// HYBRID_SECP384R1_ML_KEM_1024 (3.8+); class Group_Params has `using enum Group_Params_Code`, so
// Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768 is the same constant.
// Strings (exact, case-SENSITIVE ==): "x25519/ML-KEM-768", "secp256r1/ML-KEM-768", "secp384r1/ML-KEM-1024".
// Botan's DEFAULT Policy already lists all three hybrids first, so plain Botan::TLS::Policy use is not detectable.
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | PqOnlyPolicy::key_exchange_groups          | Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768         | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | PqOnlyPolicy::key_exchange_groups_to_offer | Botan::TLS::Group_Params_Code::HYBRID_SECP384R1_ML_KEM_1024 | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | UsingEnumPolicy::key_exchange_groups       | HYBRID_SECP256R1_ML_KEM_768 (after using enum Botan::TLS::Group_Params_Code) | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | group_from_string                          | Botan::TLS::Group_Params::from_string arg 1 "secp384r1/ML-KEM-1024" | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | text_policy                                | Botan::TLS::Text_Policy ctor arg 1 "...key_exchange_groups = x25519/ML-KEM-768 ..." | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | text_policy_set                            | Botan::TLS::Text_Policy::set arg 2 "secp256r1/ML-KEM-768 secp256r1" | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | make_policy                                | std::make_shared<Botan::TLS::Text_Policy>(kPolicyText) (constexpr with "x25519/ML-KEM-768") | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   Botan::TLS::Group_Params::X25519 / ::SECP384R1 in the same vectors   | classical groups
//   Botan::TLS::Policy default instance                                  | hybrids are the library default, not named in code

#include <botan/tls_algos.h>
#include <botan/tls_policy.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

class PqOnlyPolicy final : public Botan::TLS::Policy
{
public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override
    {
        return {Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768, Botan::TLS::Group_Params::X25519};
    }

    std::vector<Botan::TLS::Group_Params> key_exchange_groups_to_offer() const override
    {
        return {Botan::TLS::Group_Params_Code::HYBRID_SECP384R1_ML_KEM_1024};
    }
};

class UsingEnumPolicy final : public Botan::TLS::Policy
{
public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override
    {
        using enum Botan::TLS::Group_Params_Code;
        return {HYBRID_SECP256R1_ML_KEM_768, SECP256R1};
    }
};

std::optional<Botan::TLS::Group_Params> group_from_string()
{
    return Botan::TLS::Group_Params::from_string("secp384r1/ML-KEM-1024");
}

Botan::TLS::Text_Policy text_policy()
{
    return Botan::TLS::Text_Policy(
        "allow_tls12 = false\n"
        "key_exchange_groups = x25519/ML-KEM-768 secp384r1/ML-KEM-1024 x25519\n");
}

void text_policy_set(Botan::TLS::Text_Policy& policy)
{
    policy.set("key_exchange_groups", "secp256r1/ML-KEM-768 secp256r1");
}

namespace
{
constexpr const char* kPolicyText = "key_exchange_groups = x25519/ML-KEM-768 x25519\n";
}

std::shared_ptr<Botan::TLS::Policy> make_policy()
{
    return std::make_shared<Botan::TLS::Text_Policy>(kPolicyText);
}
