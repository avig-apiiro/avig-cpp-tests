// Botan FFI (botan/ffi.h, C API usable from C++ and other languages). DH is named by the function name
// (botan_privkey_create_dh, botan_privkey_load_dh, botan_pubkey_load_dh) or by the algorithm string "DH" passed to the
// generic botan_privkey_create. The group string is the same case-sensitive DL_Group name as in the C++ API.
// botan_pk_op_key_agreement_create / botan_pk_op_key_agreement are GENERIC (also ECDH, X25519).
// botan_privkey_create_dh is marked BOTAN_FFI_DEPRECATED("Use botan_privkey_create") in Botan 3 but still exported.
// Expected EncryptionAlgorithm usages:
//   DH | create_dh              | botan_privkey_create_dh arg 3 "ffdhe/ietf/2048"          | CryptoFunction=keygen KeyLength=2048
//   DH | create_generic         | botan_privkey_create arg 2 "DH" arg 3 "modp/ietf/4096"   | CryptoFunction=keygen KeyLength=4096
//   DH | load_dh                | botan_privkey_load_dh / botan_pubkey_load_dh            | (import from p, g, x / y)
// Expected NOT detected:
//   botan_pk_op_key_agreement_create / botan_pk_op_key_agreement / botan_pk_op_key_agreement_export_public | generic
//   botan_rng_init / botan_privkey_destroy                                                              | generic

#include <botan/ffi.h>

#include <cstddef>
#include <cstdint>

int create_dh(botan_rng_t rng, botan_privkey_t* key)
{
    return botan_privkey_create_dh(key, rng, "ffdhe/ietf/2048");
}

int create_generic(botan_rng_t rng, botan_privkey_t* key)
{
    return botan_privkey_create(key, "DH", "modp/ietf/4096", rng);
}

int load_dh(botan_mp_t p, botan_mp_t g, botan_mp_t x, botan_mp_t y, botan_privkey_t* priv, botan_pubkey_t* pub)
{
    int rc = botan_privkey_load_dh(priv, p, g, x);
    if (rc != 0)
    {
        return rc;
    }
    return botan_pubkey_load_dh(pub, p, g, y);
}

int agree(botan_privkey_t own, const uint8_t* peer, size_t peerLen, uint8_t* out, size_t* outLen)
{
    botan_pk_op_ka_t op = nullptr;
    int rc = botan_pk_op_key_agreement_create(&op, own, "Raw", 0);
    if (rc != 0)
    {
        return rc;
    }
    rc = botan_pk_op_key_agreement(op, out, outLen, peer, peerLen, nullptr, 0);
    botan_pk_op_key_agreement_destroy(op);
    return rc;
}
