// Botan 3.x (checked against 3.14 headers and master hash.cpp). SHA3-512 is ONLY named by the algorithm-spec string
// "SHA-3(512)" - case-sensitive, no aliases (hash.cpp matches "SHA-3({bits:int=512})"). "SHA3-512", "sha3-512",
// "SHA-3-512" are rejected (create() returns nullptr / create_or_throw throws).
// BARE "SHA-3" IS SHA3-512: 512 is the default size, so "SHA-3", "HMAC(SHA-3)", "HKDF(SHA-3)", "PBKDF2(SHA-3)" are all
// SHA3-512 (HMAC/HKDF/PBKDF2 pass the inner spec to HashFunction::create). Bare "Keccak-1600" is likewise Keccak-512.
// The SHA_3_512 class header is internal in Botan 3 (botan/internal/sha3.h), so application code uses the factories.
// The same spec appears nested inside other specs: "HMAC(SHA-3(512))", "HKDF(SHA-3(512))", "PBKDF2(SHA-3(512))",
// "PSS(SHA-3(512))", "PKCS1v15(SHA-3(512))" / legacy "EMSA_PKCS1(SHA-3(512))", "OAEP(SHA-3(512))"; plain "SHA-3(512)"
// is the ECDSA signature padding argument. Botan 3.14 adds PK_Signature_Options().with_hash("SHA-3(512)").
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | botan3_sha3_512_digest       | Botan::HashFunction::create_or_throw("SHA-3(512)")          | CryptoFunction=digest
//   SHA3-512 | botan3_sha3_512_nullable     | Botan::HashFunction::create("SHA-3(512)")                   | CryptoFunction=digest
//   SHA3-512 | botan3_sha3_default_size     | Botan::HashFunction::create_or_throw("SHA-3") (default size 512) | CryptoFunction=digest
//   SHA3-512 | botan3_sha3_512_from_constant (kSha3Spec) | constexpr "SHA-3(512)" later passed to HashFunction::create_or_throw | CryptoFunction=digest
//   SHA3-512 | botan3_hmac_sha3_512         | Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-3(512))") | CryptoFunction=mac
//   SHA3-512 | botan3_hmac_sha3_default     | Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-3)") | CryptoFunction=mac
//   SHA3-512 | botan3_hkdf_sha3_default     | Botan::KDF::create_or_throw("HKDF(SHA-3)")                  | CryptoFunction unset (KDF)
//   SHA3-512 | botan3_hkdf_sha3_512         | Botan::KDF::create_or_throw("HKDF(SHA-3(512))")             | CryptoFunction unset (KDF)
//   SHA3-512 | botan3_pbkdf2_sha3_512       | Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-3(512))") | CryptoFunction unset (KDF)
//   SHA3-512 | botan3_rsa_pss_sha3_512      | Botan::PK_Signer(key, rng, "PSS(SHA-3(512))")               | CryptoFunction=digest
//   SHA3-512 | botan3_ecdsa_sha3_512        | Botan::PK_Signer(key, rng, "SHA-3(512)")                    | CryptoFunction=digest
//   SHA3-512 | botan3_rsa_options_sha3_512  | Botan::PK_Signature_Options().with_hash("SHA-3(512)") (3.14+) | CryptoFunction=digest
//   SHA3-512 | botan3_rsa_oaep_sha3_512     | Botan::PK_Encryptor_EME(key, rng, "OAEP(SHA-3(512))")       | CryptoFunction=digest
// Expected NOT detected:
//   hash->update / final / clear    | plumbing
//   PK_Signature_Options().with_padding("PSS") | padding name only

#include <botan/auto_rng.h>
#include <botan/hash.h>
#include <botan/kdf.h>
#include <botan/mac.h>
#include <botan/pk_keys.h>
#include <botan/pk_options.h>
#include <botan/pubkey.h>
#include <botan/pwdhash.h>

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

std::vector<uint8_t> botan3_sha3_512_digest(const std::string &data)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-3(512)");
    hash->update(data);
    const auto digest = hash->final();
    return {digest.begin(), digest.end()};
}

std::vector<uint8_t> botan3_sha3_512_nullable(const std::vector<uint8_t> &data)
{
    std::unique_ptr<Botan::HashFunction> hash = Botan::HashFunction::create("SHA-3(512)");
    if (!hash) {
        return {};
    }
    return hash->process<std::vector<uint8_t>>(data);
}

std::vector<uint8_t> botan3_sha3_default_size(const std::string &data)
{
    auto hash = Botan::HashFunction::create_or_throw("SHA-3");
    return hash->process<std::vector<uint8_t>>(data);
}

constexpr const char *kSha3Spec = "SHA-3(512)";

std::vector<uint8_t> botan3_sha3_512_from_constant(const std::string &data)
{
    auto hash = Botan::HashFunction::create_or_throw(kSha3Spec);
    return hash->process<std::vector<uint8_t>>(data);
}

std::vector<uint8_t> botan3_hmac_sha3_512(const std::vector<uint8_t> &key, const std::string &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-3(512))");
    mac->set_key(key);
    mac->update(msg);
    return mac->final<std::vector<uint8_t>>();
}

std::vector<uint8_t> botan3_hmac_sha3_default(const std::vector<uint8_t> &key, const std::string &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("HMAC(SHA-3)");
    mac->set_key(key);
    mac->update(msg);
    return mac->final<std::vector<uint8_t>>();
}

Botan::secure_vector<uint8_t> botan3_hkdf_sha3_default(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    auto kdf = Botan::KDF::create_or_throw("HKDF(SHA-3)");
    return kdf->derive_key(64, std::span<const uint8_t>(secret), std::span<const uint8_t>(salt), std::span<const uint8_t>());
}

Botan::secure_vector<uint8_t> botan3_hkdf_sha3_512(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt,
                                                   const std::string &label)
{
    auto kdf = Botan::KDF::create_or_throw("HKDF(SHA-3(512))");
    return kdf->derive_key(64, std::span<const uint8_t>(secret), std::span<const uint8_t>(salt),
                           std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(label.data()), label.size()));
}

std::vector<uint8_t> botan3_pbkdf2_sha3_512(const std::string &password, const std::vector<uint8_t> &salt)
{
    auto family = Botan::PasswordHashFamily::create_or_throw("PBKDF2(SHA-3(512))");
    auto pbkdf = family->from_iterations(600000);
    std::vector<uint8_t> out(64);
    pbkdf->derive_key(out.data(), out.size(), password.data(), password.size(), salt.data(), salt.size());
    return out;
}

std::vector<uint8_t> botan3_rsa_pss_sha3_512(const Botan::Private_Key &rsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(rsa_key, rng, "PSS(SHA-3(512))");
    return signer.sign_message(msg, rng);
}

std::vector<uint8_t> botan3_ecdsa_sha3_512(const Botan::Private_Key &ecdsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(ecdsa_key, rng, "SHA-3(512)");
    return signer.sign_message(msg, rng);
}

std::vector<uint8_t> botan3_rsa_options_sha3_512(const Botan::Private_Key &rsa_key, const std::vector<uint8_t> &msg)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Signer signer(rsa_key, rng, Botan::PK_Signature_Options().with_padding("PSS").with_hash("SHA-3(512)"));
    return signer.sign_message(msg, rng);
}

std::vector<uint8_t> botan3_rsa_oaep_sha3_512(const Botan::Public_Key &rsa_key, const std::vector<uint8_t> &plain)
{
    Botan::AutoSeeded_RNG rng;
    Botan::PK_Encryptor_EME encryptor(rsa_key, rng, "OAEP(SHA-3(512))");
    return encryptor.encrypt(plain, rng);
}
