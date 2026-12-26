// Botan C FFI (<botan/ffi.h>, Botan 2.0+ and 3.x), used from C++ and from language bindings. SHA3-512 named only by
// the string argument, same spec grammar and case-sensitivity as the C++ factories ("SHA-3(512)"). Bare "SHA-3" = SHA3-512 here too.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | ffi_sha3_512         | botan_hash_init(&h, "SHA-3(512)", 0)            | CryptoFunction=digest
//   SHA3-512 | ffi_sha3_default     | botan_hash_init(&h, "SHA-3", 0) (default size 512) | CryptoFunction=digest
//   SHA3-512 | ffi_hmac_sha3_512    | botan_mac_init(&m, "HMAC(SHA-3(512))", 0)       | CryptoFunction=mac
//   SHA3-512 | ffi_pbkdf2_sha3_512  | botan_pwdhash("PBKDF2(SHA-3(512))", ...)        | CryptoFunction unset (KDF)
//   SHA3-512 | ffi_hkdf_sha3_512    | botan_kdf("HKDF(SHA-3(512))", ...)              | CryptoFunction unset (KDF)
// Expected NOT detected:
//   botan_hash_update / botan_hash_final / botan_hash_destroy | algorithm-agnostic

#include <botan/ffi.h>

#include <cstdint>
#include <string>
#include <vector>

std::vector<uint8_t> ffi_sha3_512(const std::string &data)
{
    botan_hash_t hash = nullptr;
    botan_hash_init(&hash, "SHA-3(512)", 0);
    botan_hash_update(hash, reinterpret_cast<const uint8_t *>(data.data()), data.size());
    std::vector<uint8_t> out(64);
    botan_hash_final(hash, out.data());
    botan_hash_destroy(hash);
    return out;
}

std::vector<uint8_t> ffi_sha3_default(const std::string &data)
{
    botan_hash_t hash = nullptr;
    botan_hash_init(&hash, "SHA-3", 0);
    botan_hash_update(hash, reinterpret_cast<const uint8_t *>(data.data()), data.size());
    std::vector<uint8_t> out(64);
    botan_hash_final(hash, out.data());
    botan_hash_destroy(hash);
    return out;
}

std::vector<uint8_t> ffi_hmac_sha3_512(const std::vector<uint8_t> &key, const std::string &msg)
{
    botan_mac_t mac = nullptr;
    botan_mac_init(&mac, "HMAC(SHA-3(512))", 0);
    botan_mac_set_key(mac, key.data(), key.size());
    botan_mac_update(mac, reinterpret_cast<const uint8_t *>(msg.data()), msg.size());
    std::vector<uint8_t> out(64);
    botan_mac_final(mac, out.data());
    botan_mac_destroy(mac);
    return out;
}

std::vector<uint8_t> ffi_pbkdf2_sha3_512(const std::string &password, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> out(64);
    botan_pwdhash("PBKDF2(SHA-3(512))", 600000, 0, 0, out.data(), out.size(), password.data(), password.size(),
                  salt.data(), salt.size());
    return out;
}

std::vector<uint8_t> ffi_hkdf_sha3_512(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> out(64);
    botan_kdf("HKDF(SHA-3(512))", out.data(), out.size(), secret.data(), secret.size(), salt.data(), salt.size(),
              nullptr, 0);
    return out;
}
