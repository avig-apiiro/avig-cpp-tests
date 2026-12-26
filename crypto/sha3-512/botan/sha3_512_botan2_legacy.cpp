// Botan 2.19 (end of life 2024, still in distros and vendored trees). Besides the "SHA-3(512)" factory string, Botan 2
// exposes the classes Botan::SHA_3_512 (fixed size) and Botan::SHA_3 (runtime size, ctor arg = output bits) in the
// public header botan/sha3.h (marked BOTAN_FUTURE_INTERNAL_HEADER), and HMAC takes a raw HashFunction*.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | botan2_sha3_512_class        | Botan::SHA_3_512                                   | CryptoFunction=digest
//   SHA3-512 | botan2_sha3_runtime_bits     | Botan::SHA_3(512) (ctor argument 512)              | CryptoFunction=digest
//   SHA3-512 | botan2_hmac_sha3_512_object  | Botan::HMAC(new Botan::SHA_3_512)                  | CryptoFunction=mac
//   SHA3-512 | botan2_factory               | Botan::HashFunction::create("SHA-3(512)")          | CryptoFunction=digest
//   SHA3-512 | botan2_factory_default_size  | Botan::HashFunction::create("SHA-3") (Botan 2.19 hash.cpp: arg_as_integer(0, 512)) | CryptoFunction=digest
//   SHA3-512 | botan2_get_kdf               | Botan::get_kdf("HKDF(SHA-3(512))")                 | CryptoFunction unset (KDF)
// Expected NOT detected:
//   Botan::SHA_3(256) / Botan::SHA_3_256 | SHA3-256 (label SHA3-256)
//   Botan::Keccak_1600 (default ctor)   | Keccak-512 (ctor default output_bits = 512), pre-FIPS padding, no LIM label

#include <botan/hash.h>
#include <botan/hmac.h>
#include <botan/kdf.h>
#include <botan/keccak.h>
#include <botan/sha3.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

Botan::secure_vector<uint8_t> botan2_sha3_512_class(const std::string &data)
{
    Botan::SHA_3_512 hash;
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_sha3_runtime_bits(const std::string &data)
{
    Botan::SHA_3 hash(512);
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_hmac_sha3_512_object(const std::vector<uint8_t> &key, const std::string &msg)
{
    Botan::HMAC hmac(new Botan::SHA_3_512);
    hmac.set_key(key);
    hmac.update(msg);
    return hmac.final();
}

Botan::secure_vector<uint8_t> botan2_factory(const std::string &data)
{
    std::unique_ptr<Botan::HashFunction> hash(Botan::HashFunction::create("SHA-3(512)"));
    hash->update(data);
    return hash->final();
}

Botan::secure_vector<uint8_t> botan2_factory_default_size(const std::string &data)
{
    std::unique_ptr<Botan::HashFunction> hash(Botan::HashFunction::create("SHA-3"));
    hash->update(data);
    return hash->final();
}

Botan::secure_vector<uint8_t> botan2_get_kdf(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::unique_ptr<Botan::KDF> kdf(Botan::get_kdf("HKDF(SHA-3(512))"));
    return kdf->derive_key(64, secret.data(), secret.size(), salt.data(), salt.size());
}

Botan::secure_vector<uint8_t> botan2_sha3_256_not_512(const std::string &data)
{
    Botan::SHA_3 hash(256);
    hash.update(data);
    return hash.final();
}

Botan::secure_vector<uint8_t> botan2_keccak_default_not_sha3(const std::string &data)
{
    Botan::Keccak_1600 hash;
    hash.update(data);
    return hash.final();
}
