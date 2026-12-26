// Botan C FFI (botan/ffi.h), used from C, C++ and language bindings. The algorithm is a string argument:
// botan_privkey_create(&key, "<algo>", "<params>", rng) with algo "ECDH" (params = curve name, default "secp256r1"),
// "X25519" / "Curve25519" (params ignored, ""), "X448"; deprecated botan_privkey_create_ecdh(&key, rng, "<curve>");
// botan_ec_privkey_create(&key, "ECDH", ec_group, rng) with a group from botan_ec_group_from_name (3.8+).
// X25519/X448 raw key loaders name the curve in the function name.
// Expected EncryptionAlgorithm usages:
//   EC | ffi_ecdh                  | botan_privkey_create "ECDH" "secp384r1"            | Curve=secp384r1
//   EC | ffi_x25519_create         | botan_privkey_create "X25519"                       | Curve=X25519
//   EC | ffi_ecdh_deprecated       | botan_privkey_create_ecdh "secp256r1"              | Curve=secp256r1
//   EC | ffi_ec_group              | botan_ec_privkey_create "ECDH" (+ botan_ec_group_from_name "secp521r1") | Curve=secp521r1
//   EC | ffi_x25519_load           | botan_privkey_load_x25519 / botan_pubkey_load_x25519 | Curve=X25519
//   EC | ffi_x448_load             | botan_privkey_load_x448                             | Curve=X448
//   EC | ffi_ecdh_load             | botan_privkey_load_ecdh "secp256k1" / botan_pubkey_load_ecdh_sec1 | Curve=secp256k1
// Expected NOT detected:
//   botan_pk_op_key_agreement_create / botan_pk_op_key_agreement alone (ffi_agree_generic) | key-type agnostic
//   botan_privkey_create "Ed25519" / "ECGDSA" (see not_ec.cpp)                            | EdDSA / non-ECDSA signature
//   (botan_privkey_create "ECDSA" and the other ECDSA FFI calls are EC: see ecdsa_botan3.cpp)

#include <botan/ffi.h>

#include <cstdint>
#include <vector>

std::vector<uint8_t> ffi_agree_generic(botan_privkey_t own, const uint8_t* peer, size_t peer_len) {
    botan_pk_op_ka_t op = nullptr;
    botan_pk_op_key_agreement_create(&op, own, "Raw", 0);
    size_t out_len = 0;
    botan_pk_op_key_agreement_size(op, &out_len);
    std::vector<uint8_t> out(out_len);
    botan_pk_op_key_agreement(op, out.data(), &out_len, peer, peer_len, nullptr, 0);
    botan_pk_op_key_agreement_destroy(op);
    return out;
}

std::vector<uint8_t> ffi_ecdh(botan_rng_t rng, const uint8_t* peer, size_t peer_len) {
    botan_privkey_t key = nullptr;
    botan_privkey_create(&key, "ECDH", "secp384r1", rng);
    botan_pk_op_ka_t op = nullptr;
    botan_pk_op_key_agreement_create(&op, key, "KDF2(SHA-256)", 0);
    std::vector<uint8_t> out(32);
    size_t out_len = out.size();
    botan_pk_op_key_agreement(op, out.data(), &out_len, peer, peer_len, nullptr, 0);
    botan_pk_op_key_agreement_destroy(op);
    botan_privkey_destroy(key);
    return out;
}

botan_privkey_t ffi_x25519_create(botan_rng_t rng) {
    botan_privkey_t key = nullptr;
    botan_privkey_create(&key, "X25519", "", rng);
    return key;
}

botan_privkey_t ffi_ecdh_deprecated(botan_rng_t rng) {
    botan_privkey_t key = nullptr;
    botan_privkey_create_ecdh(&key, rng, "secp256r1");
    return key;
}

botan_privkey_t ffi_ec_group(botan_rng_t rng) {
    botan_ec_group_t group = nullptr;
    botan_ec_group_from_name(&group, "secp521r1");
    botan_privkey_t key = nullptr;
    botan_ec_privkey_create(&key, "ECDH", group, rng);
    botan_ec_group_destroy(group);
    return key;
}

void ffi_x25519_load(const uint8_t priv[32], const uint8_t pub[32], botan_privkey_t* sk, botan_pubkey_t* pk) {
    botan_privkey_load_x25519(sk, priv);
    botan_pubkey_load_x25519(pk, pub);
}

botan_privkey_t ffi_x448_load(const uint8_t priv[56]) {
    botan_privkey_t key = nullptr;
    botan_privkey_load_x448(&key, priv);
    return key;
}

void ffi_ecdh_load(botan_mp_t scalar, const uint8_t* sec1, size_t sec1_len, botan_privkey_t* sk, botan_pubkey_t* pk) {
    botan_privkey_load_ecdh(sk, scalar, "secp256k1");
    botan_pubkey_load_ecdh_sec1(pk, sec1, sec1_len, "secp256k1");
}
