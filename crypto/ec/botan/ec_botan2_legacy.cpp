// Botan 2.x (C++11, EOL end of 2024 but still in many distros/projects). Differences from Botan 3:
// X25519 is the class Botan::Curve25519_PrivateKey (header botan/curve25519; X25519_PrivateKey is a typedef of it),
// EC_Group is built from a name with the EC_Group(const std::string&) constructor, no X448, no HPKE.
// Expected EncryptionAlgorithm usages:
//   EC | ecdh_botan2               | Botan::ECDH_PrivateKey                              | Curve=brainpool512r1 (EC_Group("brainpool512r1"))
//   EC | curve25519_botan2         | Botan::Curve25519_PrivateKey                        | Curve=X25519
//   EC | x25519_typedef_botan2     | Botan::X25519_PrivateKey (typedef)                  | Curve=X25519
//   EC | ecies_botan2              | Botan::ECIES_System_Params + Botan::ECIES_Encryptor | Curve=secp256r1 CryptoFunction=Encrypt
//   EC | ecdsa_botan2              | Botan::ECDSA_PrivateKey                             | Curve=secp256r1 CryptoFunction=keygen,sign (PK_Signer "EMSA1(SHA-256)" is generic)
// Expected NOT detected:
//   Botan::PK_Key_Agreement / Botan::PK_Signer alone | key-type agnostic

#include <botan/auto_rng.h>
#include <botan/curve25519.h>
#include <botan/ec_group.h>
#include <botan/ecdh.h>
#include <botan/ecdsa.h>
#include <botan/ecies.h>
#include <botan/pubkey.h>

#include <vector>

Botan::SymmetricKey ecdh_botan2(const std::vector<uint8_t>& peer_public) {
    Botan::AutoSeeded_RNG rng;
    Botan::EC_Group group("brainpool512r1");
    Botan::ECDH_PrivateKey key(rng, group);
    Botan::PK_Key_Agreement ka(key, rng, "Raw");
    return ka.derive_key(0, peer_public);
}

Botan::SymmetricKey curve25519_botan2(const std::vector<uint8_t>& peer_public) {
    Botan::AutoSeeded_RNG rng;
    Botan::Curve25519_PrivateKey key(rng);
    Botan::PK_Key_Agreement ka(key, rng, "KDF2(SHA-256)");
    return ka.derive_key(32, peer_public);
}

std::vector<uint8_t> x25519_typedef_botan2(Botan::RandomNumberGenerator& rng) {
    Botan::X25519_PrivateKey key(rng);
    return key.public_value();
}

std::vector<uint8_t> ecies_botan2(const Botan::PointGFp& recipient, const std::vector<uint8_t>& msg) {
    Botan::AutoSeeded_RNG rng;
    const Botan::EC_Group group("secp256r1");
    const Botan::ECIES_System_Params params(group, "KDF2(SHA-256)", "AES-256/CBC", 32, "HMAC(SHA-256)", 20);
    Botan::ECIES_Encryptor encryptor(rng, params);
    encryptor.set_other_key(recipient);
    encryptor.set_initialization_vector(Botan::InitializationVector(rng, 16));
    return encryptor.encrypt(msg, rng);
}

std::vector<uint8_t> ecdsa_botan2(const std::vector<uint8_t>& msg) {
    Botan::AutoSeeded_RNG rng;
    Botan::ECDSA_PrivateKey key(rng, Botan::EC_Group("secp256r1"));
    Botan::PK_Signer signer(key, rng, "EMSA1(SHA-256)");
    return signer.sign_message(msg, rng);
}
