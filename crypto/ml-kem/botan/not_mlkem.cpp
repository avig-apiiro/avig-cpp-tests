// Botan 3: false-positive traps for ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none for ML-KEM)
// Expected NOT detected:
//   Botan::ML_DSA_PrivateKey / Botan::ML_DSA_Mode::ML_DSA_6x5        | ML-DSA signature ("ML_DSA" vs "ML_KEM")
//   Botan::create_private_key arg 1 "ML-DSA", arg 3 "ML-DSA-6x5"     | ML-DSA signature
//   Botan::FrodoKEM_PrivateKey / FrodoKEMMode::FrodoKEM640_SHAKE     | FrodoKEM, a different KEM
//   Botan::create_private_key arg 1 "FrodoKEM"                       | FrodoKEM
//   Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768                | TLS hybrid group -> TLS configs / "Hybrid-ML-KEM"
//   Botan::TLS::Group_Params::HYBRID_SECP256R1_ML_KEM_768             | TLS hybrid group -> TLS configs / "Hybrid-ML-KEM"
//   Botan::TLS::Group_Params::ML_KEM_768                              | TLS group (pure ML-KEM) -> TLS configs (TlsGroups) (TLS-only symbol = proof of TLS), see RESEARCH.md "TLS groups"
//   Botan::PK_KEM_Encryptor on an RSA key with "KDF2(SHA-256)"        | RSA-KEM through the generic KEM API

#include <botan/frodokem.h>
#include <botan/ml_dsa.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>
#include <botan/rsa.h>
#include <botan/tls_algos.h>

#include <memory>
#include <vector>

Botan::ML_DSA_PrivateKey mldsa_keygen(Botan::RandomNumberGenerator& rng)
{
    return Botan::ML_DSA_PrivateKey(rng, Botan::ML_DSA_Mode::ML_DSA_6x5);
}

std::unique_ptr<Botan::Private_Key> mldsa_generic(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("ML-DSA", rng, "ML-DSA-6x5");
}

Botan::FrodoKEM_PrivateKey frodo_keygen(Botan::RandomNumberGenerator& rng)
{
    return Botan::FrodoKEM_PrivateKey(rng, Botan::FrodoKEMMode::FrodoKEM640_SHAKE);
}

std::unique_ptr<Botan::Private_Key> frodo_generic(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("FrodoKEM", rng);
}

std::vector<Botan::TLS::Group_Params> preferred_groups()
{
    return {
        Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768,
        Botan::TLS::Group_Params::HYBRID_SECP256R1_ML_KEM_768,
        Botan::TLS::Group_Params::ML_KEM_768,
        Botan::TLS::Group_Params::X25519,
    };
}

Botan::KEM_Encapsulation rsa_kem(const Botan::RSA_PublicKey& key, Botan::RandomNumberGenerator& rng)
{
    Botan::PK_KEM_Encryptor encryptor(key, "KDF2(SHA-256)");
    return encryptor.encrypt(rng, 32);
}
