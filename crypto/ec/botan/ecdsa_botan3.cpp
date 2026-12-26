// Botan 3 ECDSA, C++ API and C FFI. Under the Go/.NET scope ECDSA is EC. ECDSA is named by the key class
// (Botan::ECDSA_PrivateKey / Botan::ECDSA_PublicKey, botan/ecdsa) or by the algorithm-name string "ECDSA" (exact,
// case-sensitive) of Botan::create_private_key(algo, rng, params) / Botan::create_ec_private_key(algo, group, rng)
// (botan/pk_algs) and of the FFI calls botan_privkey_create / botan_ec_privkey_create. ECDSA-specific FFI calls:
// botan_privkey_create_ecdsa (deprecated), botan_privkey_load_ecdsa, botan_pubkey_load_ecdsa,
// botan_pubkey_load_ecdsa_sec1 (3.10+). The curve is the same as for ECDH: EC_Group::from_name("<name>"),
// the 3rd argument of create_private_key / botan_privkey_create, or the curve-name argument of the loaders.
// Botan has no algorithm-neutral "EC" key: every EC key is created as ECDH, ECDSA, ECGDSA, ECKCDSA or SM2, so bare EC
// key generation is ECDSA_PrivateKey / ECDH_PrivateKey construction.
// PK_Signer / PK_Verifier and their hash string ("SHA-256", "EMSA1(SHA-256)" in 2.x) are algorithm-agnostic.
// Expected EncryptionAlgorithm usages:
//   EC | ecdsa_sign_verify         | Botan::ECDSA_PrivateKey                             | Curve=secp256r1 CryptoFunction=keygen,sign,verify
//   EC | ecdsa_factory             | Botan::create_private_key "ECDSA" "secp384r1"       | Curve=secp384r1 CryptoFunction=keygen
//   EC | ecdsa_factory_group       | Botan::create_ec_private_key "ECDSA" (+ EC_Group::from_name "brainpool256r1") | Curve=brainpool256r1 CryptoFunction=keygen
//   EC | ecdsa_verify_caller_key   | Botan::ECDSA_PublicKey (constructor from group + point) | Curve=secp521r1 CryptoFunction=verify
//   EC | ffi_ecdsa                 | botan_privkey_create "ECDSA" "secp256k1"            | Curve=secp256k1 CryptoFunction=keygen
//   EC | ffi_ecdsa_deprecated      | botan_privkey_create_ecdsa "secp384r1"              | Curve=secp384r1 CryptoFunction=keygen
//   EC | ffi_ecdsa_group           | botan_ec_privkey_create "ECDSA" (+ botan_ec_group_from_name "secp256r1") | Curve=secp256r1 CryptoFunction=keygen
//   EC | ffi_ecdsa_load            | botan_privkey_load_ecdsa "secp256r1" / botan_pubkey_load_ecdsa_sec1 "secp256r1" | Curve=secp256r1
// Expected NOT detected:
//   Botan::PK_Signer / Botan::PK_Verifier / botan_pk_op_sign_create alone | algorithm-agnostic; the key decides
//   "SHA-256" padding string                                              | hash label

#include <botan/auto_rng.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/ffi.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>

#include <memory>
#include <span>
#include <vector>

bool ecdsa_sign_verify(std::span<const uint8_t> msg) {
    Botan::AutoSeeded_RNG rng;
    Botan::ECDSA_PrivateKey key(rng, Botan::EC_Group::from_name("secp256r1"));
    Botan::PK_Signer signer(key, rng, "SHA-256");
    const std::vector<uint8_t> sig = signer.sign_message(msg, rng);
    Botan::PK_Verifier verifier(key, "SHA-256");
    return verifier.verify_message(msg, sig);
}

std::unique_ptr<Botan::Private_Key> ecdsa_factory(Botan::RandomNumberGenerator& rng) {
    return Botan::create_private_key("ECDSA", rng, "secp384r1");
}

std::unique_ptr<Botan::Private_Key> ecdsa_factory_group(Botan::RandomNumberGenerator& rng) {
    const auto group = Botan::EC_Group::from_name("brainpool256r1");
    return Botan::create_ec_private_key("ECDSA", group, rng);
}

bool ecdsa_verify_caller_key(const Botan::EC_AffinePoint& point, std::span<const uint8_t> msg,
                             std::span<const uint8_t> sig) {
    Botan::ECDSA_PublicKey pub(Botan::EC_Group::from_name("secp521r1"), point);
    Botan::PK_Verifier verifier(pub, "SHA-512");
    return verifier.verify_message(msg, sig);
}

botan_privkey_t ffi_ecdsa(botan_rng_t rng) {
    botan_privkey_t key = nullptr;
    botan_privkey_create(&key, "ECDSA", "secp256k1", rng);
    return key;
}

botan_privkey_t ffi_ecdsa_deprecated(botan_rng_t rng) {
    botan_privkey_t key = nullptr;
    botan_privkey_create_ecdsa(&key, rng, "secp384r1");
    return key;
}

botan_privkey_t ffi_ecdsa_group(botan_rng_t rng) {
    botan_ec_group_t group = nullptr;
    botan_ec_group_from_name(&group, "secp256r1");
    botan_privkey_t key = nullptr;
    botan_ec_privkey_create(&key, "ECDSA", group, rng);
    botan_ec_group_destroy(group);
    return key;
}

std::vector<uint8_t> ffi_ecdsa_load(botan_mp_t scalar, const uint8_t* sec1, size_t sec1_len, const uint8_t* msg,
                                    size_t msg_len, botan_rng_t rng) {
    botan_privkey_t priv = nullptr;
    botan_privkey_load_ecdsa(&priv, scalar, "secp256r1");
    botan_pubkey_t pub = nullptr;
    botan_pubkey_load_ecdsa_sec1(&pub, sec1, sec1_len, "secp256r1");
    botan_pk_op_sign_t op = nullptr;
    botan_pk_op_sign_create(&op, priv, "SHA-256", 0);
    botan_pk_op_sign_update(op, msg, msg_len);
    std::vector<uint8_t> sig(132);
    size_t sig_len = sig.size();
    botan_pk_op_sign_finish(op, rng, sig.data(), &sig_len);
    sig.resize(sig_len);
    botan_pk_op_sign_destroy(op);
    botan_pubkey_destroy(pub);
    botan_privkey_destroy(priv);
    return sig;
}
