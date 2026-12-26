// Botan 3 (C++20) EC key agreement, ECIES and HPKE. ECDH / X25519 / X448 are named by the key class
// (Botan::ECDH_PrivateKey, Botan::X25519_PrivateKey, Botan::X448_PrivateKey) or by the algorithm-name string of
// Botan::create_private_key ("ECDH", "X25519", alias "Curve25519", "X448"; exact, case-sensitive). The curve is a string
// to Botan::EC_Group::from_name (3.x) or the deprecated EC_Group(std::string_view) constructor, or the 3rd argument of
// create_private_key; Botan group names: "secp256r1", "secp384r1", "secp521r1", "secp256k1", "brainpool256r1",
// "brainpool384r1", "brainpool512r1", "sm2p256v1", "frp256v1", ... (default for "ECDH" with no params: "secp256r1").
// PK_Key_Agreement is algorithm-agnostic: its KDF string ("Raw", "HKDF(SHA-256)", "KDF2(SHA-256)") does not name EC.
// Headers: botan/ecdh, botan/x25519, botan/x448, botan/ec_group, botan/pk_algs, botan/pubkey, botan/ecies, botan/hpke (3.14+).
// Expected EncryptionAlgorithm usages:
//   EC | ecdh_from_name            | Botan::ECDH_PrivateKey                              | Curve=secp256r1 (EC_Group::from_name)
//   EC | ecdh_deprecated_group     | Botan::ECDH_PrivateKey                              | Curve=secp384r1 (deprecated EC_Group(string) ctor)
//   EC | x25519_agree              | Botan::X25519_PrivateKey                            | Curve=X25519
//   EC | x448_agree                | Botan::X448_PrivateKey                              | Curve=X448
//   EC | factory_ecdh              | Botan::create_private_key "ECDH" "brainpool256r1"   | Curve=brainpool256r1 (Botan spelling; CanonicalCurve has no mapping)
//   EC | factory_curve25519        | Botan::create_private_key "Curve25519"              | Curve=X25519 (alias)
//   EC | ecies_encrypt             | Botan::ECIES_System_Params + Botan::ECIES_Encryptor | Curve=secp521r1 CryptoFunction=Encrypt
//   EC | ecies_decrypt             | Botan::ECIES_Decryptor                              | Curve not visible (key from caller) CryptoFunction=Decrypt
//   EC | hpke_x25519_seal          | Botan::HPKE::KEM_Code::DHKEM_X25519 (Suite / Private_Key::generate) | Curve=X25519 CryptoFunction=Encrypt
//   EC | hpke_p256_open            | Botan::HPKE::KEM_Code::DHKEM_P256                   | Curve=P-256 CryptoFunction=Decrypt
//   EC | EcdhSession::EcdhSession  | std::unique_ptr<Botan::ECDH_PrivateKey> via std::make_unique | Curve=secp256r1 (template argument of make_unique)
// Expected NOT detected:
//   Botan::PK_Key_Agreement / derive_key alone (agree_generic) | key-type agnostic
//   Botan::HPKE::KDF_Code / AEAD_Code values                   | HPKE KDF / AEAD, not EC

#include <botan/auto_rng.h>
#include <botan/ec_group.h>
#include <botan/ecdh.h>
#include <botan/ecies.h>
#include <botan/hpke.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>
#include <botan/x25519.h>
#include <botan/x448.h>

#include <memory>
#include <span>
#include <vector>

Botan::SymmetricKey ecdh_from_name(std::span<const uint8_t> peer_public) {
    Botan::AutoSeeded_RNG rng;
    const auto group = Botan::EC_Group::from_name("secp256r1");
    Botan::ECDH_PrivateKey key(rng, group);
    Botan::PK_Key_Agreement ka(key, rng, "Raw");
    return ka.derive_key(0, peer_public);
}

Botan::SymmetricKey ecdh_deprecated_group(std::span<const uint8_t> peer_public) {
    Botan::AutoSeeded_RNG rng;
    Botan::ECDH_PrivateKey key(rng, Botan::EC_Group("secp384r1"));
    Botan::PK_Key_Agreement ka(key, rng, "HKDF(SHA-384)");
    return ka.derive_key(32, peer_public);
}

Botan::SymmetricKey x25519_agree(std::span<const uint8_t> peer_public) {
    Botan::AutoSeeded_RNG rng;
    Botan::X25519_PrivateKey key(rng);
    Botan::PK_Key_Agreement ka(key, rng, "HKDF(SHA-256)");
    return ka.derive_key(32, peer_public);
}

Botan::secure_vector<uint8_t> x448_agree(std::span<const uint8_t> peer_public) {
    Botan::AutoSeeded_RNG rng;
    auto key = Botan::X448_PrivateKey(rng);
    Botan::PK_Key_Agreement ka(key, rng, "Raw");
    return ka.derive_key(0, peer_public).bits_of();
}

std::unique_ptr<Botan::Private_Key> factory_ecdh(Botan::RandomNumberGenerator& rng) {
    return Botan::create_private_key("ECDH", rng, "brainpool256r1");
}

std::unique_ptr<Botan::Private_Key> factory_curve25519(Botan::RandomNumberGenerator& rng) {
    return Botan::create_private_key("Curve25519", rng);
}

std::vector<uint8_t> ecies_encrypt(const Botan::ECDH_PublicKey& recipient, std::span<const uint8_t> msg) {
    Botan::AutoSeeded_RNG rng;
    const auto group = Botan::EC_Group::from_name("secp521r1");
    const Botan::ECIES_System_Params params(group, "KDF2(SHA-256)", "AES-256/CBC", 32, "HMAC(SHA-256)", 20);
    Botan::ECIES_Encryptor encryptor(rng, params);
    encryptor.set_other_key(recipient._public_ec_point());
    encryptor.set_initialization_vector(Botan::InitializationVector(rng, 16));
    return encryptor.encrypt(msg, rng);
}

Botan::secure_vector<uint8_t> ecies_decrypt(const Botan::ECDH_PrivateKey& key, const Botan::ECIES_System_Params& params,
                                            std::span<const uint8_t> ct, const Botan::InitializationVector& iv) {
    Botan::AutoSeeded_RNG rng;
    Botan::ECIES_Decryptor decryptor(key, params, rng);
    decryptor.set_initialization_vector(iv);
    return decryptor.decrypt(ct);
}

std::vector<uint8_t> hpke_x25519_seal(std::span<const uint8_t> msg, std::vector<uint8_t>& enc) {
    Botan::AutoSeeded_RNG rng;
    using Botan::HPKE::KEM_Code;
    const Botan::HPKE::Suite suite(KEM_Code::DHKEM_X25519, Botan::HPKE::KDF_Code::HKDF_SHA256,
                                   Botan::HPKE::AEAD_Code::AES_128_GCM);
    const auto recipient = Botan::HPKE::Private_Key::generate(KEM_Code::DHKEM_X25519, rng);
    auto sender = Botan::HPKE::Sender_Context::setup_base(suite, recipient.public_key(), rng);
    enc = sender.encapsulated_key();
    return sender.seal({}, msg);
}

Botan::secure_vector<uint8_t> hpke_p256_open(const Botan::HPKE::Private_Key& key, std::span<const uint8_t> enc,
                                             std::span<const uint8_t> ct) {
    Botan::AutoSeeded_RNG rng;
    constexpr Botan::HPKE::Suite suite(Botan::HPKE::KEM_Code::DHKEM_P256, Botan::HPKE::KDF_Code::HKDF_SHA256,
                                       Botan::HPKE::AEAD_Code::ChaCha20Poly1305);
    auto recipient = Botan::HPKE::Recipient_Context::setup_base(suite, key, enc, rng);
    return recipient.open({}, ct);
}

class EcdhSession {
public:
    explicit EcdhSession(Botan::RandomNumberGenerator& rng)
            : rng_(rng), key_(std::make_unique<Botan::ECDH_PrivateKey>(rng, Botan::EC_Group::from_name("secp256r1"))) {}

    Botan::SymmetricKey agree(std::span<const uint8_t> peer_public) const {
        Botan::PK_Key_Agreement ka(*key_, rng_, "Raw");
        return ka.derive_key(0, peer_public);
    }

private:
    Botan::RandomNumberGenerator& rng_;
    std::unique_ptr<Botan::ECDH_PrivateKey> key_;
};

Botan::SymmetricKey agree_generic(const Botan::Private_Key& key, Botan::RandomNumberGenerator& rng,
                                  std::span<const uint8_t> peer_public) {
    Botan::PK_Key_Agreement ka(key, rng, "Raw");
    return ka.derive_key(0, peer_public);
}
