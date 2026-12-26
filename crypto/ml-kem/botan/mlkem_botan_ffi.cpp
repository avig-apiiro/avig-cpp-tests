// Botan 3 C FFI (<botan/ffi.h>), used from C++ by bindings and by code that wants a stable ABI.
// ML-KEM is named by string arguments: algo "ML-KEM" + params "ML-KEM-512|768|1024" for botan_privkey_create, and the
// mode string of botan_privkey_load_ml_kem / botan_pubkey_load_ml_kem (3.6+). The Kyber loaders
// botan_privkey_load_kyber / botan_pubkey_load_kyber (3.1+, deprecated) name Kyber in the symbol; the level is
// inferred from the key length at runtime, so no ParameterSet is visible.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | ffi_keygen            | botan_privkey_create arg 2 "ML-KEM", arg 3 "ML-KEM-768"  | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | ffi_kyber_keygen      | botan_privkey_create arg 2 "Kyber", arg 3 "Kyber-1024-r3" | ParameterSet=ML-KEM-1024 CryptoFunction=keygen (pre-standard)
//   ML-KEM | ffi_load_private      | botan_privkey_load_ml_kem arg 4 "ML-KEM-1024"            | ParameterSet=ML-KEM-1024
//   ML-KEM | ffi_load_public       | botan_pubkey_load_ml_kem arg 4 "ML-KEM-512"              | ParameterSet=ML-KEM-512
//   ML-KEM | ffi_load_kyber        | botan_pubkey_load_kyber                                  | (pre-standard Kyber; no ParameterSet)
// Expected NOT detected:
//   botan_pk_op_kem_encrypt_create / _create_shared_key / botan_pk_op_kem_decrypt_* | generic KEM ops
//   botan_privkey_create arg 2 "ML-DSA"                                               | signature (see not_mlkem.cpp)

#include <botan/ffi.h>

#include <cstdint>
#include <vector>

botan_privkey_t ffi_keygen(botan_rng_t rng)
{
    botan_privkey_t key = nullptr;
    if (botan_privkey_create(&key, "ML-KEM", "ML-KEM-768", rng) != BOTAN_FFI_SUCCESS)
    {
        return nullptr;
    }
    return key;
}

botan_privkey_t ffi_kyber_keygen(botan_rng_t rng)
{
    botan_privkey_t key = nullptr;
    botan_privkey_create(&key, "Kyber", "Kyber-1024-r3", rng);
    return key;
}

botan_privkey_t ffi_load_private(const std::vector<uint8_t>& raw)
{
    botan_privkey_t key = nullptr;
    botan_privkey_load_ml_kem(&key, raw.data(), raw.size(), "ML-KEM-1024");
    return key;
}

botan_pubkey_t ffi_load_public(const std::vector<uint8_t>& raw)
{
    botan_pubkey_t key = nullptr;
    botan_pubkey_load_ml_kem(&key, raw.data(), raw.size(), "ML-KEM-512");
    return key;
}

botan_pubkey_t ffi_load_kyber(const std::vector<uint8_t>& raw)
{
    botan_pubkey_t key = nullptr;
    botan_pubkey_load_kyber(&key, raw.data(), raw.size());
    return key;
}

std::vector<uint8_t> ffi_encapsulate(botan_pubkey_t peer, botan_rng_t rng, std::vector<uint8_t>& sharedOut)
{
    botan_pk_op_kem_encrypt_t op = nullptr;
    std::vector<uint8_t> encapsulated(1568);
    sharedOut.resize(32);
    size_t encLen = encapsulated.size();
    size_t sharedLen = sharedOut.size();
    if (botan_pk_op_kem_encrypt_create(&op, peer, "Raw") == BOTAN_FFI_SUCCESS)
    {
        botan_pk_op_kem_encrypt_create_shared_key(op, rng, nullptr, 0, 32, sharedOut.data(), &sharedLen,
                                                  encapsulated.data(), &encLen);
        botan_pk_op_kem_encrypt_destroy(op);
    }
    encapsulated.resize(encLen);
    return encapsulated;
}
