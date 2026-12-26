// Botan C FFI (botan/ffi.h, Botan 2.0+ / 3.x), used from C++ and by language bindings. Same "SHA-512-256" spec
// strings, passed as `const char *`.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | ffi_sha512_256_digest   | botan_hash_init(&h, "SHA-512-256", 0)                 | CryptoFunction=digest
//   SHA-512/256 | ffi_hmac_sha512_256     | botan_mac_init(&m, "HMAC(SHA-512-256)", 0)            | CryptoFunction=mac
//   SHA-512/256 | ffi_pbkdf2_sha512_256   | botan_pwdhash("PBKDF2(SHA-512-256)", ...)             | CryptoFunction unset (KDF)
//   SHA-512/256 | ffi_hkdf_sha512_256     | botan_kdf("HKDF(SHA-512-256)", ...)                   | CryptoFunction unset (KDF)
//   SHA-512/256 | ffi_rsa_sign            | botan_pk_op_sign_create(&op, key, "PSS(SHA-512-256)", 0) | CryptoFunction=digest
// Expected NOT detected:
//   botan_hash_update / botan_hash_final / botan_hash_destroy / botan_mac_* plumbing | generic

#include <botan/ffi.h>

#include <string>
#include <vector>

std::vector<uint8_t> ffi_sha512_256_digest(const std::string &data)
{
    botan_hash_t hash = nullptr;
    botan_hash_init(&hash, "SHA-512-256", 0);
    botan_hash_update(hash, reinterpret_cast<const uint8_t *>(data.data()), data.size());
    std::vector<uint8_t> out(32);
    botan_hash_final(hash, out.data());
    botan_hash_destroy(hash);
    return out;
}

std::vector<uint8_t> ffi_hmac_sha512_256(const std::vector<uint8_t> &key, const std::string &msg)
{
    botan_mac_t mac = nullptr;
    botan_mac_init(&mac, "HMAC(SHA-512-256)", 0);
    botan_mac_set_key(mac, key.data(), key.size());
    botan_mac_update(mac, reinterpret_cast<const uint8_t *>(msg.data()), msg.size());
    std::vector<uint8_t> out(32);
    botan_mac_final(mac, out.data());
    botan_mac_destroy(mac);
    return out;
}

std::vector<uint8_t> ffi_pbkdf2_sha512_256(const std::string &password, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> out(32);
    botan_pwdhash("PBKDF2(SHA-512-256)", 600000, 0, 0, out.data(), out.size(), password.c_str(), password.size(),
                  salt.data(), salt.size());
    return out;
}

std::vector<uint8_t> ffi_hkdf_sha512_256(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> out(32);
    botan_kdf("HKDF(SHA-512-256)", out.data(), out.size(), secret.data(), secret.size(), salt.data(), salt.size(),
              nullptr, 0);
    return out;
}

int ffi_rsa_sign(botan_privkey_t key, botan_pk_op_sign_t *op)
{
    return botan_pk_op_sign_create(op, key, "PSS(SHA-512-256)", 0);
}
