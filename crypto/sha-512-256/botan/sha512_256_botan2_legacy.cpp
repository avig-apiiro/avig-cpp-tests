// Botan 2.x (2.19.5) SHA-512/256. Same "SHA-512-256" string factories as Botan 3 (HashFunction::create,
// MessageAuthenticationCode::create, get_kdf("HKDF(SHA-512-256)"), PasswordHashFamily::create("PBKDF2(SHA-512-256)"),
// get_pbkdf("PBKDF2(SHA-512-256)"), PK_Signer(key, rng, "EMSA4(SHA-512-256)")), plus the then-public class
// Botan::SHA_512_256 from botan/sha2_64.h (BOTAN_PUBLIC_API(2,0); name() returns "SHA-512-256") used directly or as
// the hash of Botan::HMAC(new SHA_512_256). Build with -std=c++17 (Botan 2 does not support C++20 fully).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_class_direct   | Botan::SHA_512_256 (local object)                     | CryptoFunction=digest
//   SHA-512/256 | sha512_256_class_unique   | Botan::SHA_512_256 (std::make_unique, stored as HashFunction) | CryptoFunction=digest
//   SHA-512/256 | Sha512_256 alias          | using Sha512_256 = Botan::SHA_512_256                 | CryptoFunction=digest
//   SHA-512/256 | hmac_from_class           | Botan::SHA_512_256 (new, argument of Botan::HMAC)     | CryptoFunction=mac
//   SHA-512/256 | sha512_256_by_name        | Botan::HashFunction::create("SHA-512-256")            | CryptoFunction=digest
//   SHA-512/256 | hkdf_legacy               | Botan::get_kdf("HKDF(SHA-512-256)")                   | CryptoFunction unset (KDF)
//   SHA-512/256 | pbkdf2_legacy             | Botan::get_pbkdf("PBKDF2(SHA-512-256)")               | CryptoFunction unset (KDF)
//   SHA-512/256 | rsa_emsa4_sign            | Botan::PK_Signer(key, rng, "EMSA4(SHA-512-256)")      | CryptoFunction=digest
// Expected NOT detected:
//   Botan::SHA_512 / Botan::SHA_384 (same header) | plain SHA-512 / SHA-384

#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/hmac.h>
#include <botan/kdf.h>
#include <botan/pbkdf.h>
#include <botan/pk_keys.h>
#include <botan/pubkey.h>
#include <botan/sha2_64.h>

#include <memory>
#include <string>
#include <vector>

using Sha512_256 = Botan::SHA_512_256;

std::vector<uint8_t> sha512_256_class_direct(const std::string &data)
{
    Botan::SHA_512_256 hash;
    hash.update(data);
    return hash.final_stdvec();
}

std::unique_ptr<Botan::HashFunction> sha512_256_class_unique()
{
    return std::make_unique<Botan::SHA_512_256>();
}

std::vector<uint8_t> sha512_256_alias(const std::string &data)
{
    Sha512_256 hash;
    hash.update(data);
    return hash.final_stdvec();
}

std::vector<uint8_t> hmac_from_class(const std::vector<uint8_t> &key, const std::string &msg)
{
    Botan::HMAC mac(new Botan::SHA_512_256);
    mac.set_key(key);
    mac.update(msg);
    return mac.final_stdvec();
}

std::unique_ptr<Botan::HashFunction> sha512_256_by_name()
{
    return Botan::HashFunction::create("SHA-512-256");
}

std::vector<uint8_t> hkdf_legacy(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    std::unique_ptr<Botan::KDF> kdf(Botan::get_kdf("HKDF(SHA-512-256)"));
    return Botan::unlock(kdf->derive_key(32, secret.data(), secret.size(), salt.data(), salt.size()));
}

std::vector<uint8_t> pbkdf2_legacy(const std::string &password, const std::vector<uint8_t> &salt)
{
    std::unique_ptr<Botan::PBKDF> pbkdf(Botan::get_pbkdf("PBKDF2(SHA-512-256)"));
    return Botan::unlock(pbkdf->derive_key(32, password, salt.data(), salt.size(), 100000).bits_of());
}

std::vector<uint8_t> rsa_emsa4_sign(const Botan::Private_Key &rsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(rsa_key, rng, "EMSA4(SHA-512-256)");
    return signer.sign_message(msg, rng);
}
