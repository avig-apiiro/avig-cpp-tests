// Botan 3.x SHA-512/256. Botan names it ONLY by the algorithm-spec string "SHA-512-256" (dash, not slash): exact,
// case-sensitive match in src/lib/hash/hash.cpp (`if(algo_spec == "SHA-512-256")`), documented in
// doc/api_ref/hash.rst. "SHA-512/256", "SHA512-256", "SHA-512(256)" return nullptr / throw. The class Botan::SHA_512_256
// lives in botan/sha2_64.h, which is an internal header in Botan 3 (public in Botan 2 - see sha512_256_botan2_legacy.cpp).
// The string appears bare or nested inside another spec: "HMAC(SHA-512-256)", "HKDF(SHA-512-256)",
// "HKDF-Extract(SHA-512-256)", "HKDF-Expand(SHA-512-256)", "PBKDF2(SHA-512-256)", signature paddings
// "PSS(SHA-512-256)" / "PKCS1v15(SHA-512-256)" (legacy aliases EMSA4 / EMSA_PKCS1 / EMSA3 still parsed in
// src/lib/pubkey/pk_options_impl.cpp) / plain "SHA-512-256" for ECDSA, PK_Signature_Options::with_hash.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_digest           | Botan::HashFunction::create_or_throw("SHA-512-256")         | CryptoFunction=digest
//   SHA-512/256 | sha512_256_optional         | Botan::HashFunction::create("SHA-512-256")                  | CryptoFunction=digest
//   SHA-512/256 | sha512_256_from_constant    | kHashSpec = "SHA-512-256" (constexpr std::string_view passed to HashFunction::create_or_throw) | CryptoFunction=digest
//   SHA-512/256 | sha512_256_pipe             | Botan::Hash_Filter("SHA-512-256")                           | CryptoFunction=digest
//   SHA-512/256 | hmac_sha512_256             | Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-512-256)") | CryptoFunction=mac
//   SHA-512/256 | hmac_drbg_sha512_256        | Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-512-256)") (HMAC_DRBG PRF) | CryptoFunction=mac
//   SHA-512/256 | hkdf_sha512_256             | Botan::KDF::create_or_throw("HKDF(SHA-512-256)")            | CryptoFunction unset (KDF)
//   SHA-512/256 | pbkdf2_sha512_256           | Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-512-256)") | CryptoFunction unset (KDF)
//   SHA-512/256 | rsa_pss_sha512_256_sign     | Botan::PK_Signer(key, rng, "PSS(SHA-512-256)")              | CryptoFunction=digest (RSA label from the key)
//   SHA-512/256 | ecdsa_sha512_256_sign       | Botan::PK_Signer(key, rng, "SHA-512-256")                   | CryptoFunction=digest
//   SHA-512/256 | sign_with_options           | Botan::PK_Signature_Options().with_hash("SHA-512-256")      | CryptoFunction=digest (Botan 3.14+)
// Expected NOT detected:
//   "PSS" in sign_with_options / Botan::AutoSeeded_RNG | padding scheme and RNG, not a hash
//   Botan::hex_encode                                  | encoding

#include <botan/auto_rng.h>
#include <botan/filters.h>
#include <botan/hash.h>
#include <botan/hex.h>
#include <botan/hmac_drbg.h>
#include <botan/kdf.h>
#include <botan/mac.h>
#include <botan/pipe.h>
#include <botan/pk_keys.h>
#include <botan/pk_options.h>
#include <botan/pubkey.h>
#include <botan/pwdhash.h>

#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::string_view kHashSpec = "SHA-512-256";

}

std::vector<uint8_t> sha512_256_digest(const std::string &data)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-512-256");
    hash->update(data);
    return hash->final_stdvec();
}

std::unique_ptr<Botan::HashFunction> sha512_256_optional()
{
    return Botan::HashFunction::create("SHA-512-256");
}

std::string sha512_256_from_constant(const std::string &data)
{
    auto hash = Botan::HashFunction::create_or_throw(kHashSpec);
    hash->update(data);
    return Botan::hex_encode(hash->final());
}

std::string sha512_256_pipe(const std::string &data)
{
    Botan::Pipe pipe(new Botan::Hash_Filter("SHA-512-256"));
    pipe.process_msg(data);
    return Botan::hex_encode(pipe.read_all());
}

std::vector<uint8_t> hmac_sha512_256(const std::vector<uint8_t> &key, const std::string &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-512-256)");
    mac->set_key(key);
    mac->update(msg);
    return mac->final_stdvec();
}

std::unique_ptr<Botan::RandomNumberGenerator> hmac_drbg_sha512_256()
{
    return std::make_unique<Botan::HMAC_DRBG>(Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-512-256)"));
}

std::vector<uint8_t> hkdf_sha512_256(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt,
                                     const std::vector<uint8_t> &label)
{
    auto kdf = Botan::KDF::create_or_throw("HKDF(SHA-512-256)");
    return kdf->derive_key<std::vector<uint8_t>>(32, secret, salt, label);
}

std::vector<uint8_t> pbkdf2_sha512_256(const std::string &password, const std::vector<uint8_t> &salt)
{
    auto family = Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-512-256)");
    auto pbkdf = family->from_params(600000);
    std::vector<uint8_t> out(32);
    pbkdf->hash(out, password, salt);
    return out;
}

std::vector<uint8_t> rsa_pss_sha512_256_sign(const Botan::Private_Key &rsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(rsa_key, rng, "PSS(SHA-512-256)");
    return signer.sign_message(msg, rng);
}

std::vector<uint8_t> ecdsa_sha512_256_sign(const Botan::Private_Key &ecdsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(ecdsa_key, rng, "SHA-512-256");
    return signer.sign_message(msg, rng);
}

std::vector<uint8_t> sign_with_options(const Botan::Private_Key &rsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(rsa_key, rng, Botan::PK_Signature_Options().with_hash("SHA-512-256").with_padding("PSS"));
    return signer.sign_message(msg, rng);
}
