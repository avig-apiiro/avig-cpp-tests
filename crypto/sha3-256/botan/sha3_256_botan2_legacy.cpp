// Botan 2.19 (end of life 2024, still in distros and vendored trees). Besides the "SHA-3(256)" factory string, Botan 2
// exposes the classes Botan::SHA_3_256 (fixed size) and Botan::SHA_3 (runtime size, ctor arg = output bits) in the
// public header botan/sha3.h (marked BOTAN_FUTURE_INTERNAL_HEADER), and HMAC takes a raw HashFunction*.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | botan2_sha3_256_class        | Botan::SHA_3_256                                   | CryptoFunction=digest
//   SHA3-256 | botan2_sha3_runtime_bits     | Botan::SHA_3(256) (ctor argument 256)              | CryptoFunction=digest
//   SHA3-256 | botan2_hmac_sha3_256_object  | Botan::HMAC(new Botan::SHA_3_256)                  | CryptoFunction=mac
//   SHA3-256 | botan2_factory               | Botan::HashFunction::create("SHA-3(256)")          | CryptoFunction=digest
//   SHA3-256 | botan2_get_kdf               | Botan::get_kdf("HKDF(SHA-3(256))")                 | CryptoFunction unset (KDF)
// Expected NOT detected:
//   Botan::SHA_3(512) / Botan::SHA_3_512 | SHA3-512 (label SHA3-512)

#include <botan/hash.h>
#include <botan/hmac.h>
#include <botan/kdf.h>
#include <botan/sha3.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

Botan::secure_vector<uint8_t> botan2_sha3_256_class(const std::string &data)
{
    Botan::SHA_3_256 hash;
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_sha3_runtime_bits(const std::string &data)
{
    Botan::SHA_3 hash(256);
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_hmac_sha3_256_object(const std::vector<uint8_t> &key, const std::string &msg)
{
    Botan::HMAC hmac(new Botan::SHA_3_256);
    hmac.set_key(key);
    hmac.update(msg);
    return hmac.final();
}

Botan::secure_vector<uint8_t> botan2_factory(const std::string &data)
{
    std::unique_ptr<Botan::HashFunction> hash(Botan::HashFunction::create("SHA-3(256)"));
    hash->update(data);
    return hash->final();
}

Botan::secure_vector<uint8_t> botan2_get_kdf(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::unique_ptr<Botan::KDF> kdf(Botan::get_kdf("HKDF(SHA-3(256))"));
    return kdf->derive_key(32, secret.data(), secret.size(), salt.data(), salt.size());
}

Botan::secure_vector<uint8_t> botan2_sha3_512_not_256(const std::string &data)
{
    Botan::SHA_3 hash(512);
    hash.update(data);
    return hash.final();
}
