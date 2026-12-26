// Botan false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   Botan::ECDSA_PrivateKey + PK_Signer "SHA-256" (ecdsa)            | ECDSA -> DigitalSignature "Elliptic Curve" (same EC_Group::from_name curve call!)
//   Botan::create_private_key "ECDSA" / "ECGDSA" / "ECKCDSA"        | EC signature schemes -> DigitalSignature
//   Botan::Ed25519_PrivateKey / Botan::Ed448_PrivateKey / create_private_key "Ed25519" | EdDSA -> DigitalSignature "Edwards-curve"
//   Botan::create_private_key "SM2" / "SM2_Enc"                     | SM2 has no LIM label today (decision for later)
//   Botan::DH_PrivateKey + DL_Group "modp/ietf/2048"                | finite-field DH -> DH label
//   Botan::create_private_key "ML-KEM" "ML-KEM-768"                 | ML-KEM label
//   Botan::EC_Group::from_name "secp256r1" alone (curve_bits)       | curve object with no scheme
//   Botan::TLS::Group_Params::X25519 (TLS policy)                   | TLS group -> TlsGroups property (not sampled: needs botan/tls_algos)

#include <botan/auto_rng.h>
#include <botan/dh.h>
#include <botan/dl_group.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/ed25519.h>
#include <botan/ed448.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>

#include <memory>
#include <span>
#include <vector>

std::vector<uint8_t> ecdsa(std::span<const uint8_t> msg) {
    Botan::AutoSeeded_RNG rng;
    Botan::ECDSA_PrivateKey key(rng, Botan::EC_Group::from_name("secp256r1"));
    Botan::PK_Signer signer(key, rng, "SHA-256");
    return signer.sign_message(msg, rng);
}

void other_signatures(Botan::RandomNumberGenerator& rng) {
    auto a = Botan::create_private_key("ECDSA", rng, "secp384r1");
    auto b = Botan::create_private_key("ECGDSA", rng);
    auto c = Botan::create_private_key("ECKCDSA", rng);
    auto d = Botan::create_private_key("Ed25519", rng);
    Botan::Ed25519_PrivateKey ed25519(rng);
    Botan::Ed448_PrivateKey ed448(rng);
}

std::unique_ptr<Botan::Private_Key> sm2(Botan::RandomNumberGenerator& rng) {
    return Botan::create_private_key("SM2_Enc", rng);
}

Botan::SymmetricKey finite_field_dh(std::span<const uint8_t> peer) {
    Botan::AutoSeeded_RNG rng;
    Botan::DH_PrivateKey key(rng, Botan::DL_Group::from_name("modp/ietf/2048"));
    Botan::PK_Key_Agreement ka(key, rng, "Raw");
    return ka.derive_key(0, peer);
}

std::unique_ptr<Botan::Private_Key> ml_kem(Botan::RandomNumberGenerator& rng) {
    return Botan::create_private_key("ML-KEM", rng, "ML-KEM-768");
}

size_t curve_bits() {
    return Botan::EC_Group::from_name("secp256r1").get_p_bits();
}
