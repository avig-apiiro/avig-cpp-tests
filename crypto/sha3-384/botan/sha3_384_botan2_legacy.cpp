// Botan 2.19 (end of life 2024, still in distros and vendored trees). Besides the "SHA-3(384)" factory string, Botan 2
// exposes the classes Botan::SHA_3_384 (fixed size) and Botan::SHA_3 (runtime size, ctor arg = output bits) in the
// public header botan/sha3.h (marked BOTAN_FUTURE_INTERNAL_HEADER), and HMAC takes a raw HashFunction*.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-384 | botan2_sha3_384_class        | Botan::SHA_3_384                                   | CryptoFunction=digest
//   SHA3-384 | botan2_sha3_runtime_bits     | Botan::SHA_3(384) (ctor argument 384)              | CryptoFunction=digest
//   SHA3-384 | botan2_hmac_sha3_384_object  | Botan::HMAC(new Botan::SHA_3_384)                  | CryptoFunction=mac
//   SHA3-384 | botan2_factory               | Botan::HashFunction::create("SHA-3(384)")          | CryptoFunction=digest
//   SHA3-384 | botan2_get_kdf               | Botan::get_kdf("HKDF(SHA-3(384))")                 | CryptoFunction unset (KDF)
// Expected NOT detected:
//   Botan::SHA_3(512) / Botan::SHA_3_512 | SHA3-512 (label SHA3-512)
//   Botan::SHA_384 (botan/sha2_64.h)    | SHA-2 SHA-384 (label SHA-384) - "SHA_384" vs "SHA_3_384"

#include <botan/hash.h>
#include <botan/hmac.h>
#include <botan/kdf.h>
#include <botan/sha2_64.h>
#include <botan/sha3.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

Botan::secure_vector<uint8_t> botan2_sha3_384_class(const std::string &data)
{
    Botan::SHA_3_384 hash;
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_sha3_runtime_bits(const std::string &data)
{
    Botan::SHA_3 hash(384);
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_hmac_sha3_384_object(const std::vector<uint8_t> &key, const std::string &msg)
{
    Botan::HMAC hmac(new Botan::SHA_3_384);
    hmac.set_key(key);
    hmac.update(msg);
    return hmac.final();
}

Botan::secure_vector<uint8_t> botan2_factory(const std::string &data)
{
    std::unique_ptr<Botan::HashFunction> hash(Botan::HashFunction::create("SHA-3(384)"));
    hash->update(data);
    return hash->final();
}

Botan::secure_vector<uint8_t> botan2_get_kdf(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::unique_ptr<Botan::KDF> kdf(Botan::get_kdf("HKDF(SHA-3(384))"));
    return kdf->derive_key(48, secret.data(), secret.size(), salt.data(), salt.size());
}

Botan::secure_vector<uint8_t> botan2_sha3_512_not_384(const std::string &data)
{
    Botan::SHA_3 hash(512);
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_sha2_384_not_sha3(const std::string &data)
{
    Botan::SHA_384 hash;
    hash.update(data);
    return hash.final();
}
