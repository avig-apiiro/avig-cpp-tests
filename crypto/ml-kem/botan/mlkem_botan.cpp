// Botan 3 (3.14.1 checked; ML-KEM since 3.6.0, Kyber R3 since 3.0). Headers: <botan/ml_kem.h> (ML-KEM names, 3.6+) and
// <botan/kyber.h> (Kyber names). In every released 3.x the real classes are Botan::Kyber_PrivateKey /
// Kyber_PublicKey / KyberMode, and ml_kem.h only adds aliases:
//   using ML_KEM_Mode = KyberMode; using ML_KEM_PublicKey = Kyber_PublicKey; using ML_KEM_PrivateKey = Kyber_PrivateKey;
// (Botan master/4.x inverts this: the ML_KEM_* classes are real and the Kyber_* names are deprecated typedefs.)
// The parameter set is an enum value Botan::KyberMode::ML_KEM_768 / ML_KEM_Mode::ML_KEM_768, or a string passed to
// KyberMode(std::string_view) / create_private_key: exact, case-SENSITIVE "ML-KEM-512|768|1024",
// "Kyber-512|768|1024-r3", "Kyber-512|768|1024-90s-r3". create_private_key algo names: "ML-KEM" (default ML-KEM-768),
// "Kyber" (default Kyber-1024-r3).
// Expected EncryptionAlgorithm usages:
//   ML-KEM | keygen_768          | Botan::ML_KEM_PrivateKey ctor, arg 2 Botan::ML_KEM_Mode::ML_KEM_768 | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | keygen_kyber_names  | Botan::Kyber_PrivateKey ctor, arg 2 Botan::KyberMode::ML_KEM_1024   | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | keygen_from_string  | Botan::ML_KEM_Mode ctor arg 1 "ML-KEM-512"                         | ParameterSet=ML-KEM-512 CryptoFunction=keygen
//   ML-KEM | keygen_generic      | Botan::create_private_key arg 1 "ML-KEM", arg 3 "ML-KEM-1024"     | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | keygen_generic_dflt | Botan::create_private_key arg 1 "ML-KEM" (no params)              | ParameterSet=ML-KEM-768 (Botan default) CryptoFunction=keygen
//   ML-KEM | load_public_768     | Botan::ML_KEM_PublicKey ctor (bytes, ML_KEM_Mode::ML_KEM_768)      | ParameterSet=ML-KEM-768
//   ML-KEM | load_private_seed   | Botan::ML_KEM_PrivateKey ctor (seed, ML_KEM_Mode::ML_KEM_768)      | ParameterSet=ML-KEM-768
//   ML-KEM | kyber_r3_keygen     | Botan::Kyber_PrivateKey ctor, arg 2 Botan::KyberMode::Kyber768_R3  | ParameterSet=ML-KEM-768 CryptoFunction=keygen (pre-standard Kyber)
//   ML-KEM | kyber_r3_generic    | Botan::create_private_key arg 1 "Kyber", arg 3 "Kyber-512-r3"     | ParameterSet=ML-KEM-512 CryptoFunction=keygen (pre-standard Kyber)
//   ML-KEM | kyber_90s           | Botan::KyberMode::Kyber1024_90s                                    | ParameterSet=ML-KEM-1024 (Kyber-90s variant; judgment call, see RESEARCH.md)
//   ML-KEM | MlKemParty (class)  | std::unique_ptr<Botan::ML_KEM_PrivateKey> member, make_unique(.., ML_KEM_Mode::ML_KEM_768) | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   Botan::PK_KEM_Encryptor / encrypt / Botan::PK_KEM_Decryptor / decrypt | generic KEM API (FrodoKEM, McEliece, RSA-KEM too)
//   Botan::PKCS8::load_key / Botan::X509::load_key                         | generic key loading
//   Botan::KEM_Encapsulation                                                | result type, generic

#include <botan/auto_rng.h>
#include <botan/kyber.h>
#include <botan/ml_kem.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>

#include <memory>
#include <span>
#include <vector>

Botan::ML_KEM_PrivateKey keygen_768(Botan::RandomNumberGenerator& rng)
{
    return Botan::ML_KEM_PrivateKey(rng, Botan::ML_KEM_Mode::ML_KEM_768);
}

Botan::Kyber_PrivateKey keygen_kyber_names(Botan::RandomNumberGenerator& rng)
{
    return Botan::Kyber_PrivateKey(rng, Botan::KyberMode::ML_KEM_1024);
}

Botan::ML_KEM_PrivateKey keygen_from_string(Botan::RandomNumberGenerator& rng)
{
    const Botan::ML_KEM_Mode mode("ML-KEM-512");
    return Botan::ML_KEM_PrivateKey(rng, mode);
}

std::unique_ptr<Botan::Private_Key> keygen_generic(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("ML-KEM", rng, "ML-KEM-1024");
}

std::unique_ptr<Botan::Private_Key> keygen_generic_dflt(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("ML-KEM", rng);
}

Botan::ML_KEM_PublicKey load_public_768(std::span<const uint8_t> encoded)
{
    return Botan::ML_KEM_PublicKey(encoded, Botan::ML_KEM_Mode::ML_KEM_768);
}

Botan::ML_KEM_PrivateKey load_private_seed(std::span<const uint8_t> seed)
{
    return Botan::ML_KEM_PrivateKey(seed, Botan::ML_KEM_Mode::ML_KEM_768);
}

Botan::Kyber_PrivateKey kyber_r3_keygen(Botan::RandomNumberGenerator& rng)
{
    return Botan::Kyber_PrivateKey(rng, Botan::KyberMode::Kyber768_R3);
}

std::unique_ptr<Botan::Private_Key> kyber_r3_generic(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("Kyber", rng, "Kyber-512-r3");
}

Botan::Kyber_PrivateKey kyber_90s(Botan::RandomNumberGenerator& rng)
{
    return Botan::Kyber_PrivateKey(rng, Botan::KyberMode::Kyber1024_90s);
}

class MlKemParty
{
  public:
    MlKemParty() : m_key(std::make_unique<Botan::ML_KEM_PrivateKey>(m_rng, Botan::ML_KEM_Mode::ML_KEM_768)) {}

    std::vector<uint8_t> public_bits() const
    {
        return m_key->public_key_bits();
    }

    Botan::secure_vector<uint8_t> decapsulate(std::span<const uint8_t> encapsulated)
    {
        Botan::PK_KEM_Decryptor decryptor(*m_key, m_rng, "Raw");
        return decryptor.decrypt(encapsulated, 32);
    }

  private:
    Botan::AutoSeeded_RNG m_rng;
    std::unique_ptr<Botan::ML_KEM_PrivateKey> m_key;
};

Botan::KEM_Encapsulation encapsulate(const Botan::Public_Key& peer, Botan::RandomNumberGenerator& rng)
{
    Botan::PK_KEM_Encryptor encryptor(peer, "Raw");
    auto result = encryptor.encrypt(rng);
    return result;
}
