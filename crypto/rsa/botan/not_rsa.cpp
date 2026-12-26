// Botan false-positive traps for RSA. PK_Signer / PK_Verifier / PK_Encryptor_EME / create_private_key are shared by
// every public-key algorithm; RSA is only implied by an RSA key class, the "RSA" algorithm name, or an RSA-only padding
// string. "RSA" in TLS policy strings is TLS configuration, not an RSA usage.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   Botan::create_private_key "ECDSA" / "Ed25519" / "DH" / "ML-KEM"   | other algorithms
//   Botan::PK_Signer arg 3 "SHA-256" / "EMSA1(SHA-256)"              | ECDSA/DSA hash spec, not RSA padding
//   Botan::PK_Signer arg 3 "" (Ed25519 default)                       | not RSA
//   Botan::PK_Encryptor_EME over Botan::ElGamal_PublicKey "OAEP(SHA-256)" | ElGamal with OAEP; RSA-or-ElGamal ambiguity, key type decides
//   Botan::TLS::Policy override returning {"RSA", "ECDSA"}            | TLS signature-method policy -> TLS detection
//   Botan::TLS::Policy allowed_key_exchange_methods {"ECDH", "DH"}     | TLS
//   "rsa" substring in a file path string                             | text

#include <botan/auto_rng.h>
#include <botan/elgamal.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>
#include <botan/tls_policy.h>

#include <memory>
#include <string>
#include <vector>

void other_keys(Botan::RandomNumberGenerator& rng)
{
    auto ec = Botan::create_private_key("ECDSA", rng, "secp256r1");
    auto ed = Botan::create_private_key("Ed25519", rng);
    auto dh = Botan::create_private_key("DH", rng, "modp/ietf/2048");
    auto kem = Botan::create_private_key("ML-KEM", rng, "ML-KEM-768");
    Botan::PK_Signer ecdsa_signer(*ec, rng, "SHA-256");
    Botan::PK_Signer ecdsa_emsa1(*ec, rng, "EMSA1(SHA-256)");
    Botan::PK_Signer ed_signer(*ed, rng, "");
}

std::vector<uint8_t> elgamal_oaep(const Botan::ElGamal_PublicKey& pub, Botan::RandomNumberGenerator& rng, const std::vector<uint8_t>& msg)
{
    Botan::PK_Encryptor_EME enc(pub, rng, "OAEP(SHA-256)");
    return enc.encrypt(msg, rng);
}

class AppTlsPolicy final : public Botan::TLS::Policy
{
  public:
    std::vector<std::string> allowed_signature_methods() const override { return {"RSA", "ECDSA"}; }
    std::vector<std::string> allowed_key_exchange_methods() const override { return {"ECDH", "DH"}; }
};

std::string key_path()
{
    return "/etc/app/keys/server-rsa.pem";
}
